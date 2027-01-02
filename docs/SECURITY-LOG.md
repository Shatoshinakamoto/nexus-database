# Security log

## 2026-12-26 — Replacing a file on Windows waits for a short lock, with a limit
- **Type:** hardening (reliability of an atomic write)
- **CVE / CWE / advisory:** none; CWE-367 (one step, never a mix), CWE-400 (the wait ends)
- **Severity:** not scored; a write failed, no data was lost or shown.
- **Affected:** `crates/nxdb/src/` `partition.rs`, `store_edit.rs`, `store_journal.rs`, on Windows only
- **What changed:** one function renames for all three. It tries again only for access denied (5), a sharing violation (32) and a
  lock violation (33), at most 80 times with 25 ms between.
- **Why it is secure now:** the replacement is still one rename, so a reader sees the old file or the new one. Any other error, and a
  lock that lasts, is returned, and the temp file is removed as before.
- **Dependencies:** none added or changed.
- **Verification:** a test holds the old file for 200 ms and then checks the new content; the library and integration tests and
  clippy, on the owner's Windows PC.

## 2026-12-26 — Shared model blobs: one writer, safe removal, checked reuse (NXDB-62)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-367, CWE-662 (no locking), CWE-345, CWE-400
- **Severity:** no CVSS. No program called the library before this change, so no user data was at risk.
- **Affected:** `crates/nxdb/src/sharing.rs`
- **What changed:** an OS advisory lock and a re-read of the index around every change; the index is synced and saved
  before blobs are deleted; an id is not replaced in place; a blob is re-hashed before it is shared; files are
  streamed; the index has a size limit.
- **Why it is secure now:** concurrent writers cannot lose each other's references, a crash cannot leave a model
  pointing at a deleted blob, and a damaged blob is refused instead of being relied on (NIST SI-7).
- **Verification:** `sharing::tests` (a second handle keeps the first one's models; a damaged blob is neither shared
  nor exported), `tests/share_cli.rs`, clippy with `-D warnings`.

## 2026-12-26 — A mirrored vote is checked by the replica, not trusted from the primary (NXDB-105)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345 (insufficient verification of data authenticity), CWE-347 (improper
  verification of a cryptographic signature), CWE-294 (authentication bypass by capture-replay), CWE-400 / CWE-835
  (uncontrolled resource use, infinite loop), CWE-74 (injection into a query string)
- **Severity:** no CVSS. Before this change a replica held no votes at all, so nothing was wrongly trusted; the risk
  addressed is the one a naive fix would have created, namely a replica taking a primary's word for a score.
- **Affected:** `crates/nxdb/src/serve_votes.rs`, `serve_packs.rs`, `serve.rs`, `docs/features/network-server.md`,
  `docs/commands/nxdb.md`
- **What changed:** a stored vote keeps its counts and its Ed25519 signature; a read-only export hands votes out as
  the voter signed them; `replica pull-packs` mirrors them and puts each one through `serve_votes::record`, the path
  a node's vote takes.
- **Why it is secure now:** the replica verifies the signature itself (CWE-345, CWE-347) and applies the same
  replay rule (newer replaces, equal or older refused — CWE-294), the same time window, the same
  publisher-cannot-vote rule and the same caps, so a primary can neither invent a vote nor inflate a count. An
  entry whose signature was not kept is never handed on, which fails closed rather than asking a replica to trust
  it. The walk is bounded by the primary's cursor, 64 pages and a strictly forward cursor (CWE-400, CWE-835), and
  the cursor is allow-listed before it goes into a query string (CWE-74). Votes stay counts only: no question text,
  token or path is in an entry, and a voter key is public in a vote by design (NIST IA-3, SC-13, AU-10).
- **Verification:** `cargo test --offline --locked -p nxdb --tests --examples` (836 passed, 0 failed, 3 ignored),
  including `a_replica_mirrors_the_signed_votes_and_checks_them_itself` (the exported signature verifies away from
  the server with the voter's key alone; the mirrored tally equals the primary's; a second pull keeps nothing; a
  changed count is refused) and `the_export_leaves_out_an_entry_that_kept_no_signature`;
  `cargo clippy --offline --locked -p nxdb --all-targets -- -D warnings` clean; `gitleaks detect` clean.

## 2026-12-26 — Skills hold what was shown, and skills that send stay here
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-223, OWASP LLM06, NIST SP 800-53 AC-6
- **Severity:** not scored; not listed in KEV (own code, no CVE)
- **Affected:** `crates/nxdb/src/` `body_skills.rs`, `body_demo.rs`, `body.rs`, `body_pack.rs`, `mcp_body.rs`, `lessons.rs`, `bin/nxdb.rs`
- **What changed:** a pack no longer holds own skills that send, pay or delete. A skill made from a demonstration is made of the steps
  that were shown and not of another way between the same screens. Typed text on the last screen is named, and a list that is cut
  names typed text first and counts the rest. A merge of lessons keeps the evidence of a fix that is not proven.
- **Why it is secure now:** a step that cannot be taken back is never offered to other people's agents, also not to older programs
  without a check of their own (OWASP LLM06, AC-6). A person hears about every text that a skill does not type (CWE-223).
- **Residual risk:** the check reads English words in the name of a control. It does not know icon-only buttons, key shortcuts, or
  a text that is named inside a button.
- **Dependencies:** none added or changed.
- **Verification:** each new test failed on the code before; then the commands of the repository's CI, run locally: `cargo test --locked -p nxdb --tests --examples` 916 passed, 0 failed, 3 ignored; `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean; `cargo audit --deny warnings` and gitleaks 8.30.1 without a finding.

## 2026-12-26 — Sheets, CSV and Parquet files are read as untrusted input (OMS-D1 to D6)
- **Type:** hardening (controls of a new feature)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59 (row file of a view), CWE-94 (formulas), CWE-190 (arithmetic), CWE-400, CWE-409 and CWE-674 (size, unpacking, depth), CWE-117 and CWE-150 (messages), CWE-354 (table files)
- **Severity:** not scored; not listed in KEV (own code, no CVE)
- **Affected:** `crates/nxdb/src/table/` (new), `crates/nxdb/src/bin/nxdb.rs`, `crates/nxdb/src/cli_options.rs`
- **What changed:** nxdb reads three new kinds of files from other people: `.nxs` sheets, CSV files and Parquet files.
- **Why it is secure now:** a formula is a closed expression language with its own parser; it can't call a program, open a file or use the network. Every size, depth and number of digits has a limit before work starts, and arithmetic that would overflow becomes a rounded number or an error. A view names its row file with a relative path inside its own folder. The Parquet reader is safe Rust, checks every length against the file and stops unpacking at a limit; what it does not know (nested columns, other codecs) is refused by name. Table files are nxdb partitions, so their checksums are checked before use. Details: [features/tables.md](features/tables.md), section 3 (NIST SI-10, SC-5, SSDF PW.5).
- **Dependencies:** none added or changed.
- **Verification:** on 2026-12-26 with Rust 1.97.0, the commands of the repository's CI run locally: `cargo test --locked -p nxdb --tests --examples` 833 passed, 0 failed, 3 ignored; `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean; `cargo audit --deny warnings` (0.23.0) and `gitleaks` 8.30.1 (history and files) without a finding.

## 2026-12-26 — The secret scan blocks on the tested commit and warns about other branches
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-798, CWE-540
- **Severity:** none; no real credential was found. The finding was a made-up token in a test
- **Affected:** `.github/workflows/ci.yml`, job `secrets`
- **What changed:** the scan read every branch, so a finding on one unfinished branch failed every pull request. The blocking scan
  now reads the tested commit with its whole history, and the files. A second scan reads all other branches and warns.
- **Why it is secure now:** nothing can reach `main` without the blocking scan (NIST SP 800-53 SI-4, IA-5(7)), and a credential on
  another branch is still reported. Residual: a warning does not stop anyone, so read it.
- **Verification:** gitleaks 8.30.1 in the cloud. The old command found 1 value, the made-up token, on the branch of another
  change, and none in this one. That value is in `.gitleaksignore` by now; both new scans end without a finding.

## 2026-12-26 — Damage that was silent is refused, and names, keys and approvals stay with their body
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-354 and CWE-345 (journal records, bridge digest), CWE-359 (names from other
  machines), CWE-862 (an approval copied with a body), CWE-190 (a length that wraps), CWE-770 (overlapping records),
  CWE-345 with NIST SC-12 (vault key of another body), CWE-212 and CWE-459 (a forgotten text in an older copy), CWE-73 (a
  file of the user overwritten), CWE-354 (bytes that no hash covers), CWE-400 (a budget used up by refused requests),
  CWE-754 (a part left out without a word), CWE-362 (two programs with one skill run)
- **Severity:** not scored; not listed in KEV (own code, no CVE)
- **Affected:** `crates/nxdb/src/` `store_journal.rs`, `words.rs`, `families.rs`, `knowledge.rs`, `body.rs`, `body_atlas.rs`,
  `body_fork.rs`, `body_vault.rs`, `body_pack.rs`, `body_skills.rs`, `body_runs.rs`, `mcp_body.rs`, `lessons.rs`, `serve_packs.rs`,
  `serve_intents.rs`, `serve.rs`, `snapshot.rs`, `snapshot_server.rs`, `catdb_bridge.rs`,
  `engram_nvme_table.rs`, `lineage.rs`, `store_tiers.rs`, `body_code.rs`, `partition.rs`, `wear.rs`, `adaptive_io_and_guards.rs`,
  `store_import.rs`, `bin/nxdb.rs`, `Cargo.toml`. In the pre-releases v0.1.0-alpha.1 to alpha.5: the edit journal, the longest word, the
  fractions, the bridge file, the blocks over 1 MiB, the code index over a file of the user, the bytes outside the segments, the
  wear ledger, the guard without a word and the compiled skills that leave out typed text (alpha.5 also has the engram table). Vault, packs, fork, labels, snapshots, store tiers and runs that survive a restart were
  never in a release
- **What changed:**
  - A journal record whose mark or length was changed is damage, not the end of the file. Only the traces of an interrupted
    append (the file ends early, or a 512-byte sector was never written) count as one.
  - A label counts as this machine's own only when the checkpoint or the journal says so. Unknown origin counts as another
    machine's.
  - A copy of a body takes no unused approval with it: one yes of the person stands for one action.
  - The vault key must open one of the body's fields before it is used.
  - The commons refuses a pack whose screen map holds a step that cannot be undone, as it did for skills.
  - The longest word has a length of its own in the word index. A wrong path no longer becomes a new, empty server folder.
  - The digest of a bridge file covers every field with its length. Overlapping records of an engram table are refused, so a
    small file cannot ask for much memory.
  - A store that was moved keeps its record of the copies on the warm drive until it owns that folder. Files there that no
    record names are listed, and are removed or replaced only on the person's word (`apply --remove-unlisted`): after an older
    backup was put back they can be the only copy of newer data. A file counts as an outdated copy only when its Merkle root is the
    noted one. Every removal of a warm copy first checks the current file. Archives of another state of the store are listed, named by a
    forget, and never replaced.
  - The position of a skill run in the journal, with its time, is read again under the body's lock before a step is handed out, so two
    servers cannot go on with one run side by side, also when both stand at the same step. A server that takes a run over with
    `skill_resume` gets the step that the run waits at once more, but never one that sends, pays or deletes: a person is asked.
  - Only a person ends a step that sends, pays or deletes and that the screen does not show (`body skill step-done`, a command and no tool
    for agents). It names the step by its number, so the same command given twice does not pass over the next one.
  - A skill that would leave out typed text is not compiled until the person decides. A lesson whose text in the store cannot be
    corrected, and a key that may hide behind a damaged record of an engram table, are said, not passed over.
  - A pack names no screen of an app that the person did not choose: neither a step nor a skill that goes there is in it (CWE-200). A
    pack holds both ends of every step, a snapshot is not made of a store with parts elsewhere, and a list of checksums is
    not taken for the log of a code index.
  - Damage in the old history of a body stops neither its use nor the command that removes that history; a name whose origin
    lies behind the damage is not shared.
  - A code index is written only over a free path, an empty file or an earlier code index.
  - A check of a whole partition also covers the bytes outside its segments: they must be zero.
  - A command that ends with an error is charged to the wear budget with what it had written, not with what it had planned.
  - A topic guard that is on needs a word. Refused packs of a replica, and files that `compose --render` could not read, are
    reported.
- **Why it is secure now:** a changed byte of a committed record is either refused or named when it is used (NIST SI-7); a test
  changes every byte of a journal in three ways. Names, keys and approvals fail closed (NIST AC-3, AC-6, SC-12; OWASP LLM06).
  Waiting for a busy server is bound by the clock, and reading its errors has a fixed limit (CWE-400, CWE-835).
- **Accepted risk:** a label check reads English words only. The P2P-AI gateway's commons checks the skills of a pack, not its map;
  readers leave such steps out. Labels from before the last `body trim` of an older nxdb have no origin any more and are not
  shared. The digests of bridge files and engram tables have no key: they find damage, not a person who changes both.
  A pack stored before this version stays in the commons. The hash chain of `edits-log.jsonl` has no key: a person who can
  write to the store folder can write the log anew, and only a copy kept elsewhere shows it (NIST AU-9 (2)); the pages
  now say so. Zeros added to a partition file are not reported. A program that is killed stays charged with its
  planned bytes.
- **Dependencies:** no new package. `serde_json` 1.0.157 is built with its own feature `float_roundtrip`. `cargo audit --deny warnings`
  on 2026-12-26 lists no advisory for the 89 packages of the lock file (1,691 advisories loaded). KEV and NVD were not asked.
- **Verification:** locally on 2026-12-26 with the commands of `ci.yml` and Rust 1.97.0: `cargo clippy --locked -p nxdb --all-targets
  -- -D warnings` clean; `cargo test --locked -p nxdb --tests --examples` 875 passed, 0 failed, 3 ignored (measurements) in 43
  programs; gitleaks over the files and the history clean. Nearly every repair has a test of its own that failed before, among them
  `two_servers_never_both_hand_out_the_steps_of_one_run`, `a_damaged_index_key_is_never_answered_as_not_found` and
  `old_damage_does_not_stop_a_body_of_an_older_nxdb`. Not run on Windows yet
## 2026-12-26 — A pack cannot claim it closed a gap it has no signed skill for
- **Type:** hardening (a new surface, built with its checks)
- **CVE / CWE / advisory:** none. CWE-345 (insufficient verification of data authenticity), CWE-290 (spoofing), CWE-294 (replay), CWE-359 (privacy), CWE-770 (allocation without limits).
- **Severity:** not scored; no CVE. The board is advice about where to look, never a permission: a node still imports only from publishers its owner listed and checks every replayed step against the live screen.
- **Affected:** new `crates/nxdb/src/serve_intents.rs`, `crates/nxdb/src/body_pack.rs` (`skill_pairs`), `crates/nxdb/src/serve_packs.rs` (`PackSummary::pairs`), `crates/nxdb/src/serve.rs` (two routes), `crates/nxdb/src/serve_embodied.rs`.
- **What changed:** the gap board of NXDB-104 was built with the gateway's rules and this server's signatures: a replay report is Ed25519-signed over a domain-separated message holding pack, app, version, intent, counts and time; it can only name a pair that the publisher signed inside the skill, inside the segment, inside the head's digest, for an app the head lists; the publisher's own key is refused; one entry is kept per key, pack, app, version and intent, a newer report replaces the older one and an equal or older one is refused; a voter at its limit of 32 entries gives up its own oldest, never another voter's; a gap row needs k distinct reporters and an answer k distinct testers before the board calls it closed; and k keys reporting failure, not outnumbered, open the gap again.
- **Why it is secure now:** every claim on the board is traceable to a signature the publisher or the tester made, and no count can be inflated by resending or by one key with many version labels (NIST IA-7, SI-10, SC-13; OWASP ASVS V5.1, V2.9). Counts only are shown, never a key (NIST AU-9 privacy, plan rule ENW-R3).
- **Residual risk:** k keys held by one person can close a gap with a bad skill (Sybil); the people who asked then report it as failing and it opens again. Whoever holds a server token can make keys, so k is a cost, not a proof. Nothing is paid for a closed gap: crediting a publisher would need the project owner's decision and a record of the moment of closing, because the board is recomputed from the reports that are alive now.
- **Verification:** `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean; `cargo test --locked -p nxdb --test embodied_network` 10 passed, with the new `the_gap_board_names_the_pack_that_closed_a_gap` over real sockets (publisher refused, unknown pair refused, open below k, closed at k with the moment named, one key one voice, three failures reopening it, another app version not counting, both filters refused).

## 2026-12-26 — Fitting the escalation policy on its own output is refused
- **Type:** hardening (an unusual input that nothing checked)
- **CVE / CWE / advisory:** none. CWE-1025 (comparison with the wrong thing), CWE-754 (unusual condition not checked).
- **Severity:** not scored; no CVE. It needs no attacker: the plain mistake of passing the output of `nexus-runtime decide --escalate-below` to `escalate fit` was enough, and the result was a stored temperature that quietly looked better than it is.
- **Affected:** `crates/nxdb/src/decision.rs`, `crates/nxdb/src/bin/nxdb.rs` (`nxdb escalate fit`); any `nxdb-temperatures-v1` file fitted from escalation output.
- **What changed:** `decision::escalated_lines` reads each line of a decision file and reports the 1-based numbers of records that carry a top-level `escalation` field (at most `MAX_ESCALATED_REPORTED` = 8, only the top level, never more records than `parse_jsonl` itself reads). `escalate fit` calls it for every file before it fits, and ends with exit code 1, the file and the lines named, and the temperatures file untouched.
- **Why it is secure now:** the command fails closed on input it cannot use, instead of using it (NIST SI-10 input validation, SA-11 developer testing; OWASP ASVS V5.1). The temperature a later decision trusts is now fitted on one model's own decisions only.
- **Residual risk:** a record that came from the escalated model but carries no `escalation` field cannot be told apart; `escalate decide --attempt 1` exists for that case and is the caller's to pass. The field is read at the top level only, which is where `nexus-runtime decide --escalate-below` writes it.
- **Verification:** `cargo test -p nxdb --lib -- decision` 4 passed (new `escalation_output_is_found_by_line`: blank lines keep their place, a non-object line cannot carry the field, a nested `escalation` does not count, the cap holds) and `cargo test -p nxdb --test partial_results_cli` 10 passed (new `escalate_fit_refuses_a_file_that_was_already_escalated`: exit 1, the line named, no temperatures file written, and the same records without the field fit).

## 2026-12-26 — Checks that see a cut log, exit codes that fail closed, and approvals beside a running agent
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-778 and CWE-345 (a cut or deleted log passed its check), CWE-754 (a failed check or job ended with exit 0, impossible decision records were decided), CWE-354 (a damaged copy counted as good), CWE-362 and CWE-667 (the lock of a body), CWE-248 and CWE-191 (crashes), CWE-459 (half files), CWE-200 and CWE-178 (a store's own files on the partition routes)
- **Severity:** not scored; not listed in KEV (own code, no CVE). No access for a stranger: item 9 needs a reader token of the server. The log checks matter when someone with write access to the folder wants to hide an edit
- **Affected:** `crates/nxdb/src/` `audit_chain.rs`, `body.rs`, `mcp.rs`, `mcp_body.rs`, `store_edit.rs`, `store_tiers.rs`, `replica.rs`, `serve_packs.rs`, `partition.rs`, `knowledge_branch.rs`, `branch_apply.rs`, `formats.rs`, `serve.rs`, `snapshot.rs`, `lessons.rs`, `decision.rs`, `bin/nxdb.rs`, and without a security effect `store.rs`, `router.rs`, `roles.rs`, `store_import.rs`, `body_code.rs`, `compose.rs`
- **What changed:**
  1. `store log` and `store history` compare the edit log with the number of edits that the store itself has counted. Lines cut off the end, and a deleted log, are reported with exit 1. The root of the last edit and of the last compaction must match as well, and a store whose state cannot be read ends with exit 1. A snapshot names how many edits its store had had, so that the check also works in a pulled store; a file that only has the name of a snapshot manifest excuses nothing.
  2. `serve-audit verify` and `body verify` take `--head HEX`, a hash that was noted elsewhere. The advice to note it was there before, but no command could use it.
  3. An entry that follows a line without its line end starts on a line of its own. Before, both were glued together and the chain broke at the next check.
  4. `nxdb mcp --allow-write` holds the writer lock of a body for one tool call instead of its whole life, and reads the body again when another program changed it. So a person can approve an irreversible step while the agent that asked for it runs. A skill run whose skill was removed or changed meanwhile is dropped. The lock is given back after a failed write too, and the next call reads the body from the disk.
  5. `replica sync` and `replica pull-packs` read and hash the files that are there already, instead of trusting the root in the file itself, and copy a damaged one again. `replica` refuses store folders, because a sync could delete the router of a store. A damaged list in the replica is replaced after every partition was checked.
  6. `escalate` never uses a decision record whose numbers cannot be true. `decide` read a probability of 5 as "confident" and answered `accept`.
  7. `store tiers verify` ends with exit 1 when it found an error, and `apply` when a move was refused. `code` commands with an unusable index end with exit 1 instead of "no such symbol", and `code undo` no longer writes into it. `store import`, `roles import`, `escalate decide` and `compose-batch` end with exit 1 when they did only a part of their work.
  8. `cat --out` publishes the new file only when every chunk passed its check. A closed pipe or a full disk no longer ends a command in a crash (exit 101) after its work was done, and no longer ends a running `nxdb mcp`.
  9. The partition routes of `nxdb serve` answer 404 for the files that a store keeps for its owner: lesson memory, research cache, import list, edits and id index. A reader token gets answers to questions, and with these routes it could read all notes of the lesson memory and all remembered links at once.
  10. The wear budget is charged with all bytes really written, not with the texts alone, so its daily limit is reached when it should be (NIST SC-5).
  11. A fix over the size limit is refused by every way into the lesson memory. A cut one could lose the step that makes it safe.
- **Why it is secure now:** a check that cannot vouch for something says so and ends with an error (NIST SI-7, AU-9, AU-10, SI-10; fail closed), and the human gate for irreversible steps works in the normal case, not only after the agent was stopped (OWASP LLM06, NIST AC-3).
- **Accepted risk:** someone who can replace the store, its log and every noted head can still hide an edit; keep heads or copies of the logs on another machine. What was written after a head was noted is vouched for by nothing. The partition routes of `nxdb serve` do not serve the document partitions of a store, on purpose (NIST AC-6). `--count-uses` lets a reading program write one small file of numbers into the store folder; it is off by default.
- **Dependencies:** none added or changed. `cargo audit --deny warnings` on 2026-12-26: 89 crates, no advisory.
- **Verification:** `cargo test --locked -p nxdb --tests --examples` on 2026-12-26 (Linux, Rust 1.97.0): 42 test programs, 799 passed, 0 failed, 3 ignored. `cargo clippy --locked -p nxdb --all-targets -- -D warnings` and `gitleaks` over the history and the files: nothing found. Each fault was first shown on the version before the fix. New tests: a cut and a deleted edit log, a noted head (log and journal), two writers of one body in turn with an open skill run, an approval beside a running server, a store refused by `replica` on both sides, a flipped byte in a copy, impossible decision records, merge conflicts between new documents, a partition of both layouts exported. Not run on Windows yet.

## 2026-12-26 — A forgotten text no longer comes from a running server, and "nothing found" is no longer a guess
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-212 and CWE-524 (forgotten text from a cache), CWE-636 and CWE-754 (an answer although the store could not be read), CWE-345 and OWASP LLM09 (a source for a number that it does not hold), CWE-362 and CWE-367 (a store read while it is edited; a document forgotten by a number that had changed hands), CWE-639
- **Severity:** not scored; not listed in KEV (own code, no CVE). No access to data that the client could not read before: a forgotten text could still be shown by `nxdb mcp` to its own client until a restart
- **Affected:** `crates/nxdb/src/` `store.rs`, `store_edit.rs`, `cache.rs`, `serve.rs`, `mcp.rs`, `mcp_lessons.rs`, `lessons.rs`, `notebook.rs`, `compose.rs`, `bin/nxdb.rs`, and without a security effect `serve_votes.rs`, `feasibility.rs`, `bandwidth_aware_planner.rs`, `lineage.rs`, `tools.rs`, `knowledge_branch.rs`
- **What changed:**
  1. A store handle notes the size and time of the router, the edits checkpoint and the edits journal. `nxdb serve` and `nxdb mcp` compare them before each answer and open the store again after an outside edit, with an empty cache. When that fails they answer 503 or `store_unavailable`, never from the old state.
  2. `nxdb serve` refuses a folder without a usable store at the start. Its search routes answer 503 when the store cannot be opened and name the partitions that cannot be read (topic and shard). A failed open is remembered for 5 seconds, so requests cannot make the server read a damaged store again and again (CWE-400).
  3. An open that meets an edit by another program reads the store again, three times at most, the last time under the edit lock.
  4. A citation needs every value of the sentence as an equal value in the shown passage: both texts are read with the same rules into amounts, dates and names, and nothing is searched inside a longer number or name. Characters that nobody sees (zero width spaces) are left out of the answer, so that a reader sees what was compared. When in doubt the sentence stays without a source.
  5. The notebook leaves out an unreadable file only when it is in a topic where no part of the picked documents was found. The answer counts it, and its text says that parts may be missing.
  6. A failure after a verified fix is counted also when the store that holds the taught summary cannot be edited, and a full memory still records new failures then.
  7. A lesson forgets a taught document only when its source is this lesson. Before, `lesson_verify`, `lesson_delete` and the merging of families could remove a document of a person that had taken over the number of a summary; it needed a summary forgotten by hand and a compacted store.
- **Why it is secure now:** what was removed is not served from memory (NIST SI-12, MP-6), a check that cannot be made is reported instead of passed (NIST SI-7, fail closed), and a source is named only for what it says.
- **Accepted risk:** a program that replaces a store file by one of the same size and puts the old time back is not noticed; what is read is still checked against its hashes. Votes for made-up app versions can still move the score of a pack; the page calls scores advice. In a citation only values are compared exactly, not the words around them: "at most 5 bar" can get the source of "at least 5 bar", "nine bar" that of "8 bar", and "16 cores and 8 threads" that of "8 cores and 16 threads", when enough other words match.
- **Dependencies:** none added or changed. `cargo audit --deny warnings` on 2026-12-26: 89 crates, no advisory.
- **Verification:** `cargo test --locked -p nxdb --tests --examples` on 2026-12-26 (Linux, Rust 1.97.0): 42 test programs, 799 passed, 0 failed, 3 ignored. `cargo clippy --locked -p nxdb --all-targets -- -D warnings` and `gitleaks` over the history and the files: nothing found. Each fault was first shown on the version before the fix. The citation check was also measured on 251 sentences that we made for this purpose: a wrong value got no source in 122 of 130 cases (29 before), a true sentence got its source in 103 of 121 (85 before). Not run on Windows yet.

## 2026-12-26 — A signed record written as a bare list counted here and not elsewhere (NXDB-100)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-436 (the readers of one format disagree), CWE-693 (a check was
  skipped because the data did not look the way the check expected)
- **Severity:** not scored; not listed in KEV (own code, no CVE). The signature itself was never weaker: every record
  still had to be signed by a key the reader trusts. What a publisher could do is make one reader see a skill with
  steps and another see none, so a step that cannot be undone passed the check that is meant to hold it back. Reaching
  a machine needs a pack from a publisher it trusts, or the commons' upload route
- **Affected:** `crates/nxdb/src/` `named_json.rs` (new), `body_pack.rs`, `body_directory.rs`, `serve_packs.rs`,
  `serve_embodied.rs`, `serve_votes.rs`, `serve_witness.rs`, `serve_consensus.rs`. Never in a release: the
  pre-releases up to v0.1.0-alpha.5 have no packs and none of these server routes
- **What changed:** `serde` reads a struct from a bare JSON list in field order as well as from named fields. The Go
  and JavaScript readers of the same formats refuse a list, so one signed text could be read here and refused there.
  Every record from another computer now goes through `named_json::read`, which refuses a list wherever a type asks
  for named fields, at every depth. A pack's skills are read into typed shapes before the check for steps that cannot
  be undone, and a skill that does not fit is skipped as `bad_export` instead of counting as a skill without steps.
- **Why it is secure now:** one text has one meaning for every reader of the format (NIST SI-10, CISA Secure by
  Design: parse once, strictly). A check that depends on the shape of the data cannot be stepped around by writing the
  same data another way (NIST SI-7).
- **Accepted risk:** an enum that serde buffers before it chooses a branch (`#[serde(tag = ...)]`) hides the structs
  inside it, so the server's event route reads the inner record a second time through the strict reader instead of
  refusing it in one pass. A pack stored by an older build is still served; its readers refuse it. nexus-engine's
  `nexus-embodb` reads the same pack format with serde and has to be checked for the same hole (NXDB-101).
- **Dependencies:** none added or changed.
- **Verification:** on 2026-12-26 with Rust 1.97.0: `cargo test --locked -p nxdb --tests --examples` 831 passed, 0
  failed, 3 ignored (the ignored three are measurements); `cargo clippy --locked -p nxdb --all-targets -- -D warnings`
  clean; `gitleaks` no leak. `tests/fuzz_network_records.rs` signs a list form of every record and checks that each
  reader refuses it (16 tests). Proof that the hole was real: a server built from the commit before this change
  (loopback, `--packs --embodied`) stored all four list-form packs, including one with a "Send" step; the build with
  the change refuses all four.

## 2026-12-22 — Seven faults in how records from other computers are read, found by fuzzing (NXDB-92)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-20 (app ids), CWE-359 (recipes with values, voice without consent), CWE-345 (peer counts as proof, consensus ties), CWE-367 (caches), CWE-672 (a list from the future)
- **Severity:** not scored; not listed in KEV (own code, no CVE). None gives a stranger access. Items 1 and 2 reach a server only with its admin token, items 1 and 3 reach a reader only from a publisher it trusts, and item 6 needs a list signed with the master's key. Items 4 and 5 need two writes within one tick of the file system's clock
- **Affected:** `crates/nxdb/src/` `body.rs`, `body_atlas.rs`, `body_pack.rs`, `body_skills.rs`, `serve.rs`, `serve_consensus.rs`, `serve_embodied.rs`, `serve_packs.rs`, `serve_votes.rs`, `serve_witness.rs`, `bin/nxdb.rs`. Never in a release: the pre-releases up to v0.1.0-alpha.5 have no packs and none of these server routes
- **What changed:**
  1. Every app id in a pack's signed head must be on the allow-list, for every reader, for the commons and at export. Before, only the number of apps was checked. A head with 70,000 characters of free text was stored, with a summary that the server could not read back.
  2. The commons runs the readers' content rules (`body_pack::check_v2`) before it stores a pack. A recipe with a phone number or a voice item without the speaker's consent was kept, served and counted before, although every reader refuses it.
  3. Counts that came in a pack are no longer this machine's proof. `Atlas::local_edge_counts` gives 0 of 0 for them, and compiling a skill, suggesting one and seeding competence read only that. Before, a pack could make a route appear as "compiled here", which this body then published under its own key, and could raise an app from `ask_person` to `act`.
  4. The cache of revoked keys is renewed after every list this server stores. Before, a new list with the length and file time of the old one was not seen, so a key revoked in it stayed usable until the next list.
  5. The same for the scores that the consensus shows, after every vote.
  6. A revocation list dated more than 2 minutes ahead of the server's clock is refused before anything is kept, also by `replica pull-packs`. Before, one such list made every later one "stale", so no further key could be revoked on that server.
  7. A consensus tie is broken by the content of the steps. Before, the order in which the packs were read decided, so a server could name one list as agreed before a restart and another one after it.
- **Why it is secure now:** content is checked against the same allow-lists where it enters and where it is used (NIST SI-10). Only what this machine measured is proof (NIST SI-7, OWASP LLM04). Revocation works at once and cannot be blocked by a wrong date (NIST AU-8, SC-12). Equal inputs give equal answers on every server.
- **Accepted risk:** a pack is checked when it arrives, not again later, so a voice item whose consent has ended since, or a pack stored by an older build, is still served; readers refuse both. A votes file or revocation list that another process writes into a running server's store is noticed by length and time only. A label from a pack on a screen this body walked itself is not marked as a peer's (NXDB-99). The Rust and Go readers do not yet take exactly the same texts; no signature covers less because of it (NXDB-100). nexus-engine's `nexus-embodb` reads the same pack format and has to be checked for items 1, 3 and 7 (NXDB-101).
- **Dependencies:** none added or changed.
- **Verification:** on 2026-12-22 with Rust 1.97.0, the commands of the repository's CI run locally: `cargo test --locked -p nxdb --tests --examples` 720 passed, 0 failed, 3 ignored; `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean; `gitleaks protect --staged` no leak. `tests/fuzz_network_records.rs` passed with 20 seeds and with 5,000 cases per test. For each item a test fails when the fix is taken out: `a_pack_head_takes_only_allow_listed_app_ids`, `the_commons_refuses_content_that_every_reader_refuses`, `a_route_known_only_from_a_peer_is_not_this_machines_proof`, `a_new_revocation_list_counts_at_once_even_when_the_file_looks_the_same`, `a_new_vote_counts_at_once_even_when_the_file_looks_the_same`, `fuzz_revocation_lists_only_the_master_and_only_newer`, `a_tie_between_two_lists_does_not_depend_on_the_order_of_arrival`.

## 2026-12-22 — Unknown options are refused, weak server tokens are stopped, refused requests are logged
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-636 and CWE-233 (options), CWE-319 and CWE-113 (client), CWE-521 (tokens), CWE-778 and CWE-779 (log), CWE-770 and CWE-400 (length of a log line), CWE-129 and CWE-248 (a thread that ends), CWE-532 (what a log or a message shows)
- **Severity:** not scored; not listed in KEV (own code, no CVE). Two faults could be caused over the network by a client without a token: the long log line stopped the next start of the server, not the running one; a request that begins with an empty line ended only the thread of its own connection, without a trace. Neither gave access to data. The others need an operator's own mistake: a mistyped option, a short token, or a program that uses the plain client with a remote address
- **Affected:** `crates/nxdb/src/` `cli_options.rs` (new), `bin/nxdb.rs`, `serve.rs`, `snapshot_server.rs`, `audit_chain.rs`. Released: the pre-releases v0.1.0-alpha.1, .2, .3 and .5 have the options, client, token, empty-line and missing-line faults of `nxdb serve` (alpha.1 and alpha.2 have no downloads). The chained audit log and `snapshot serve` are newer than all releases, so the fault with the long line was never in one
- **What changed:**
  1. One table lists every command with its options, and the command line is checked against it before anything else happens. An unknown option, a missing value, a second value for an option that counts once, a word too many and six options that need a partner (listed in [features/command-options.md](features/command-options.md)) are usage errors (exit 2). The message names options only; a value or a word too many is not repeated, because it may be a token. Three commands that judged a value after their first write judge it before.
  2. `NxdbClient` refuses plain HTTP to any address that is not loopback before it connects, and a token with control characters, which could add header lines.
  3. `nxdb serve` refuses tokens under 16 characters on an address other machines can reach and warns on loopback, where a tunnel could make them public. The message never holds the token.
  4. `nxdb serve` writes an audit line for a request refused while it was read. The same holds for a TLS handshake that was begun and broke off, and for a request that begins with an empty line, which ended its thread before. Connections refused as busy are counted in one line per 10 seconds: the first at once, the others when the interval is over. `snapshot serve` does the same on stderr. A connection that sends nothing (a port check) gives no line. `snapshot serve` leaves the part of an address after `?` out of its log.
  5. Method and path are shortened before they are logged (16 and 512 characters, then the full length in bytes), and the log refuses to write a line over 16 KiB. Reading allows 128 KiB, so logs written before are still verified and continued.
  6. A server whose stderr cannot be written goes on. The new line about a refused connection would otherwise have ended the thread that accepts connections; the review before the merge found this.
- **Why it is secure now:** a command does what its line says or nothing (fail closed, NIST SI-10, CM-7). Credentials cross a network only under TLS (NIST SC-8, IA-5). Refusals are on record, and no single request can make the log unreadable (NIST AU-2, AU-3, AU-5).
- **Accepted risk:** the length of a token says little about how random it is. Wrong tokens are not slowed down beyond the connection cap, so use the `openssl` line. A connection dropped because of the cap has no address in the log, and `/health` is not logged. Every other request takes a line of up to about 3.3 KB, also one without a token, so a client that can connect can make the log grow (AU-4): watch its size, and limit requests per client in the proxy or tunnel in front. A server that is killed loses the refusals counted since the last line, 10 seconds at most. A tenant's token is known to the server only as a digest, so its length is not checked at the start.
- **Dependencies:** none added or changed. `cargo audit --deny warnings` on 2026-12-22: 89 crates, no advisory.
- **Verification:** local run of the four GitHub checks on 2026-12-22 (Linux, Rust 1.97.0): `cargo test --locked -p nxdb --tests --examples` 704 passed, 0 failed, 3 ignored; `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean; `cargo audit --deny warnings` no advisory; `gitleaks detect` on the history and on the files no leak. New tests: `tests/cli_options.rs` (4), `tests/fail_closed_cli.rs` (6 more), and unit tests in `cli_options.rs`, `serve.rs` and `audit_chain.rs`. The long log line and the empty first line were reproduced with the program before this change and checked with the new one. An independent review of this change before the merge led to items 4 (handshakes, the time of the counted line) and 6.

## 2026-12-22 — Nine safety checks that did less than documented now fail closed
- **Type:** patch and hardening
- **CVE / CWE / advisory:** no CVE requested. CWE-693 and CWE-778 (guard), CWE-347 and CWE-754 (verify), CWE-347 and CWE-757 (pack policy), OWASP LLM06 (screen map), CWE-522 and CWE-598 (links), CWE-212 and CWE-459 (forget), CWE-354 (signing), CWE-276, CWE-345, CWE-367 and CWE-732 (key files and folders), CWE-1188 (second vault key)
- **Severity:** not scored; not listed in KEV (own code, no CVE). All nine need local access, a pack from a trusted publisher, or an operator who relies on a check. None lets a stranger in over the network
- **Affected:** `crates/nxdb/src/` `adaptive_io_and_guards.rs`, `bin/nxdb.rs`, `body.rs`, `body_atlas.rs`, `body_pack.rs`, `body_resolve.rs`, `body_trails.rs`, `body_vault.rs`, `branch_apply.rs`, `catalog.rs`, `lessons.rs`, `mcp.rs`, `mcp_body.rs`, `op.rs`, `sign.rs`, `snapshot.rs`, `snapshot_server.rs`, `store.rs`, `store_edit.rs`, `store_import.rs`, `store_research.rs`, `store_tiers.rs`. Released: the pre-releases v0.1.0-alpha.3 and v0.1.0-alpha.5 (alpha.1 and alpha.2 hold the same code but have no downloads) carry items 2, 5, 7 and 8 (the signing key) and 9 (`verify`, `db verify`). alpha.5 has the `topic-guard` command from before any topic was locked. Items 3, 4 and 6, the guard lock of item 1 and the vault key were never in a release
- **What changed:**
  1. The word list of the locked child-safety topic can only grow. A list already emptied in a file is reported on stderr and not changed. Each change logs the count and SHA-256 of the list before and after; refused changes are logged. A lock file makes simultaneous changes follow each other (CWE-362), and a list too large to be read again is refused before it is saved.
  2. The commands that verify or trust something, and `topic-guard`, refuse a command line they do not fully understand (CWE-636). `nxdb verify` says whether a signature was checked.
  3. The MCP pack inbox reads `NEXUS_REQUIRE_PQ` as the other two ways in did. A request can only ask for more.
  4. Shared screen maps follow the rule that shared skills already followed: no step that sends, pays, publishes, deletes or touches credentials. Edges and skills stored earlier are kept in the journal, left out of every plan and list, and never handed out step by step.
  5. Links with a secret in a parameter are refused before anything is written, in `store build`, `teach`, `import`, `research-remember`, trail items and their tools.
  6. A forget removes the outdated warm copy and names what it must not or cannot remove (sealed archives, a drive that is not connected). An owner note in each tier folder keeps a copied store from deleting files of the original; the steps for getting rid of an archive say first how many partitions exist only there.
  7. `sign` reads every chunk first. Unix key files must belong to the caller and be closed to everyone else, asked of the open file. A vault key is minted only for a body without fields.
  8. Key folders made by nxdb are 0700 from the first moment; a new key never lands inside the body folder, also not through a link or `..`.
  9. `verify`, `snapshot verify` and the quick `db verify` list what they did not check.
- **Why it is secure now:** protected settings cannot be emptied by another route (NIST CM-5, AC-3), failed attempts are on record (NIST AU-2, AU-3), checks fail closed and state their reach (NIST SI-7, CWE-347), and secrets and forgotten text are kept out or named (NIST SC-28, MP-6).
- **Correction:** the entry of 2026-12-12 about signatures said that key files owned by another account are refused. That was true on Windows only; it now holds on Linux and macOS too.
- **Accepted risk:** the program does not rewrite what a person already has. A guards file emptied earlier, links with secrets stored earlier, archives with forgotten text and key folders with open permissions stay as they are until their owner acts; the pages say how. The secret check goes by parameter names and the look of a value, so a secret in the path of a link is not seen. The check for steps that cannot be undone reads labels in English.
- **Dependencies:** none added or changed. `cargo audit --deny warnings` on 2026-12-22: 89 crates, no advisory.
- **Verification:** on 2026-12-22 with Rust 1.97.0, the commands of the repository's CI run locally: `cargo test --locked -p nxdb --tests --examples` (681 passed, 0 failed, 3 ignored; 13 of them in the new `tests/fail_closed_cli.rs`), `cargo clippy --locked -p nxdb --all-targets -- -D warnings` (no warning), `cargo audit --deny warnings` (no advisory), `gitleaks detect` over the whole history and over the files (no leak). The code also compiles for Windows (`cargo check --all-targets --target x86_64-pc-windows-gnu`); it was not run there

## 2026-12-22 — Public site: build tools no longer published, page sources checked, builder packages pinned, connections limited to the site
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-538 (files published by mistake), CWE-79, CWE-22, CWE-59, CWE-601, CWE-200, CWE-798, CWE-1104; NIST SP 800-53 AC-22, SI-7; SSDF PW.4
- **Severity:** not scored. The published scripts hold no secret and are public in the repository
- **Affected:** `site/.vercelignore` (new), `site/tools/lib/`, `site/tools/build.mjs`, `site/tools/check.mjs`, `site/tools/package.json` and `package-lock.json` (new)
- **What changed:** `site/tools/` and `site/content/` are left out of each deployment; `https://nexus-database-docs.vercel.app/tools/build.mjs` answered 200 before. Pages are rendered by one Markdown reader with raw HTML off for repository documents, a list of allowed link kinds and allow-listed file paths. The build no longer starts a shell to read the commit id (`execFileSync` with an argument list, CWE-78). Five build-time packages were added with exact versions and hashes: `markdown-it` 15.0.3, `markdown-it-container` 4.0.0, `highlight.js` 11.12.0, `katex` 0.19.1, `mermaid` 12.4.0. The Content-Security-Policy no longer allows connections to loopback addresses, and the rule that let `/examples/apps/` be framed is removed (CWE-693, CWE-1021)
- **Why it is secure now:** only what a reader needs is published (NIST AC-22). Page text cannot add script, and the site's policy would not run it (CWE-79). A wrong command, link or figure stops the build instead of reaching a reader (CWE-754)
- **Accepted risk:** the packages run on the machine that builds the site. They are installed without install scripts. Newer versions of three of them exist; all NEXUS sites should move together
- **Verification:** `npm audit` on 2026-12-22: 0 known vulnerabilities in 126 packages; `node --test site/tools/*.test.mjs`: 55 passed; `node site/tools/check.mjs`: 336 pages, no problems; `check-pages.mjs`: 52 pages, no problems. Checked on the live site on 2026-12-26 after the deployment of `0e71e97`: `/tools/build.mjs`, `/tools/package.json` and `/content/index.page` answer 404, and the pages carry the Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, HSTS, referrer and permissions policy of `site/vercel.json`

## 2026-12-22 — The name of a private repository no longer reaches the public site
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200 (exposure of internal information), CWE-1333 (the pattern has no nested repeats), CWE-532 (the check does not print the name); NIST AC-22 (publicly accessible content)
- **Severity:** not scored. No secret, code or data of the private repository was on the site; reference pages made from public documents showed its name and some paths inside it.
- **Affected:** `site/tools/ecosystem.mjs`, `site/tools/build.mjs`, the built pages and data files under `site/`
- **What changed:** `hidePrivate()` replaces the name, and a path written with it, by the words `master-service` in every file the builder writes. The site check has a fourth rule that fails when a published `.html` or `.json` file still holds the name.
- **Why it is secure now:** the rule sits in the one place where files are written, and a page written another way is caught by the check before it is published.
- **Residual risk:** the public repositories' own documents still mention the name; that text was already public and is not changed here. A new spelling has to be added to the pattern.
- **Verification:** `node --test site/tools/ecosystem.test.mjs` 8 passed; `node site/tools/check.mjs` and `node site/tools/check-ecosystem.mjs --site database` no problems

## 2026-12-22 — Visual Lab: numbers come from a checked model, reader input is cleaned, bad models fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none (no CVE). CWE-20, CWE-22, CWE-79, CWE-209, CWE-400, CWE-754, CWE-829
- **Severity:** not scored. No exploitable flaw was found. The old generic lab engines showed numbers that came from no measurement and no code, which misled readers
- **Affected:** `site/assets/lab/studio-model.js`, `site/assets/lab/scenes/_structure_studio.js`, `site/assets/lab/scenes-gemini/_chart_studio.js`, `site/assets/lab/specs/`, `site/tools/labs.mjs`, `site/tools/check-labs.mjs`, `site/tools/check.mjs`, `site/tools/build.mjs`, `site/assets/lab/boot.js`
- **What changed:** a lab is now one spec file with a model taken from the cited source code. Slider values are clamped to the slider's range and snapped to its step before the model sees them. Model output is type checked and cut to fixed limits. A model that throws or returns a wrong shape gives one fixed message with no error text. The checker refuses a spec that cites a path outside the repository, a file or name that does not exist, a wrong hand-worked example, a slider or case that changes nothing, or a spec that imports anything or names page, network, clock or random-number APIs. The command's `--only` value must be a plain lab id
- **Why it is secure now:** input validation at the one place reader input enters a model (CWE-20, NIST SI-10, ASVS V5.1); text-only output under the site's same-origin script policy (CWE-79); confined, size-limited reads of cited files (CWE-22, CWE-400); fail closed without error detail (CWE-754, CWE-209); allow-listed lab ids and generated scene files compared byte for byte (CWE-829, SSDF PW.7). The purity check on specs is a lint, not a sandbox: specs stay reviewed repository code
- **Accepted risk:** 55 labs still run on the old engines until they are converted or removed. A model is translated by hand, so a changed constant in the source is not detected automatically
- **Verification:** `node --test site/tools/labs.test.mjs` (13 pass, 0 fail), `node site/tools/check-labs.mjs` (1 lab with a spec, 55 on an old engine, 0 problems), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site database` (0 problems), gitleaks on the staged change (no leaks). Both views of the lab were opened in a headless browser at 1440 and 390 pixels wide: 5 steps each, no console errors, no overlapping labels, no sideways scrolling

## 2026-12-22 — Public site: deployments only for site changes (branch `site-live`), new workflow with a write token
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-400 (deployment allowance used up by unrelated pushes), CWE-829 and CWE-78 (what may run with a write token), CWE-20 and CWE-22 (shape of the two inputs), CWE-345 (no rewrite of the published branch).
- **Severity:** not scored. Availability only: on 2026-12-22 Vercel refused new deployments of the site ("Deployment rate limited"), so a fix could not have been published. Nothing was exposed.
- **Affected:** `site/vercel.json`, `.github/workflows/site-live.yml` (new), `site/tools/site-live.test.mjs` (new), `docs/configuration/site-vercel.md`, `docs/configuration/site-live-workflow.md` (new). No new third-party dependency and no action is used, so no CVE lookup was needed; the `gh` command comes with GitHub's runner image.
- **What changed:** Vercel no longer deploys `main`. A workflow moves the branch `site-live` forward to a commit of `main` only when that push changed a file under `site/`, and Vercel deploys that branch. `ignoreCommand` is removed.
- **Why it is secure now:** a deployment is created only for a site change, so other work cannot use up the allowance (NIST SC-5). The workflow grants nothing at the top level and `contents: write` to one job (NIST AC-6); it has no checkout and no third-party action, so no repository or outside code runs with the token (SLSA, NIST SP 800-161); its two inputs come from GitHub, are passed through `env` and are pattern-checked; the branch update is refused unless it is a fast-forward (NIST CM-3).
- **Correction:** the entry of the same day ("fewer deployments") listed as an accepted risk that it was not documented whether a skipped deployment counts toward the limit. It is documented by Vercel and it counts. That is why the first rule was not enough.
- **Accepted risk:** the workflow token can write repository contents for the length of one short job. The Vercel project's Production Branch is a dashboard setting outside the repository; until it is `site-live`, new deployments are previews.
- **Verification:** `node --test site/tools/site-live.test.mjs` (8 pass, 0 fail), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site database` (0 problems). The workflow itself first runs when this change reaches `main`.

## 2026-12-22 — Notebook: the shown part of a long passage is bounded, and citations stay strict (NXDB-91)
- **Type:** hardening (changed retrieval code that handles untrusted document text)
- **CVE / CWE / advisory:** none. CWE-400 (bounded work on stored text), CWE-135 (cuts in multi-byte text),
  OWASP LLM09 (citations only from the system's own check), NIST SI-7 (prompt and check must see the same text).
- **Severity:** not scored. No known exploit; a behaviour change reviewed for these risks before it was pushed.
- **Affected:** `crates/nxdb/src/notebook.rs` (`rank_words`, `window`, `label_len`, `bm25_top`, `shown_from`).
  No new third-party dependency, so no CVE lookup was needed.
- **What changed:** the notebook ranks with parts of hyphen and underscore words and shows, of a passage over
  1,000 characters, the part around the sentence that best matches the question instead of the first 1,000
  characters.
- **Why it is secure now:** the text of a stored document can come from anywhere, so choosing the shown part does
  a fixed amount of work per character: each sentence is scored once, the result never passes the cap, and an
  over-long first line is not kept as a heading (catdb's rule would return it whole). Cuts are made only next to
  ASCII bytes, so multi-byte text cannot cause a slice panic. The shown part is the passage's own sentences in
  their own order; no text is written by the system. Looser word matching is used only to rank and to choose the
  part: a citation still needs the strict words and the exact spans in the shown text, so no sentence becomes
  cited that the shown text does not support. The shown part is inside `shown_digest`, so a check made with
  another question, or by another build, is refused (`sources_changed`) instead of citing against other text.
- **Verification:** `cargo test --locked -p nxdb --tests --examples` (lib 508 passed, 2 ignored; all integration
  suites ok) and `cargo clippy --locked -p nxdb --all-targets -- -D warnings` on 2026-12-22. Unit tests
  `nxdb91_window_keeps_the_sentence_with_the_asked_number` (cap and no panic for multi-byte text, a sentence
  longer than the window, an over-long first line, caps 0, 1, 7 and 1,000),
  `nxdb91_hyphen_and_underscore_words_match_their_parts` (a part match alone earns no citation) and
  `nxdb91_long_passage_shows_the_asked_part_and_both_halves_agree` (same digest from both halves, another
  question gives another digest). `gitleaks protect --staged`: no leaks.

## 2026-12-22 — Gap counts hold menu words and numbers only; reports state only measured numbers (NXDB-67, NXDB-69)
- **Type:** hardening (new store kind, three MCP tools, four CLI commands)
- **CVE / CWE / advisory:** none. CWE-20 (allow-listed app, intent, reason and version; stored rows checked again
  on read), CWE-359 / CWE-200 (no screen text in a row or a report), CWE-770 (row cap), CWE-190 (saturating
  counts), CWE-682 (no number published that was not measured), OWASP LLM06 (write tool only with
  `--allow-write`).
- **Severity:** not scored. No known exploit; this is a new input surface built with its controls.
- **Affected:** `crates/nxdb/src/body_gaps.rs` (new), `body_atlas.rs` (`a11y_measured`), `body_skills.rs`
  (`list_by`, `tagged`), `body_pack.rs` (`skill_intents`), `mcp_body.rs`, `mcp.rs` (one more understood pattern),
  `bin/nxdb.rs`. No new third-party dependency, so no CVE lookup was needed.
- **What changed:** the body counts "could not do this" per app and intent and builds the report bodies the
  P2P-AI gateway's gap board takes. Skills can be listed by intent, and a pack's intents read as one list.
- **Why it is secure now:** a note takes an app id on the atlas' allow-list, one of 14 menu words (no pay, send,
  publish, delete or credential word exists) and one of four reasons; anything else is refused with a fixed code
  before a record is written (NIST SI-10). A row holds counts and two times, a report holds ids, menu words and
  numbers, so screen text cannot leave through it. Stored rows are checked again on every read and a row no note
  could have written refuses the list and the reports (`damaged_gap`) instead of reaching the network board. The
  accessibility report sums only screens whose every control reported reachability, so "not measured" is never
  published as "0 unreachable"; a gap is withheld once a tagged skill arrived after its last failure. The MCP
  tools are off unless the operator names the store, the only write tool needs `--allow-write`, and no tool
  sends a report or forgets a row (NIST AC-6). `body_pack::skill_intents` fails closed on a malformed segment or
  an off-menu word, so an index built from it cannot carry a free word. Every note is a record of the
  hash-chained journal (NIST AU-10).
- **Accepted risk:** notes come from the agent and can be wrong or inflated by a confused model; they are counts
  the person reads, `min_count` keeps single notes off the board, the row cap bounds the store, and sending stays
  a separate step under the person's control. The gateway applies its own k-anonymity and daily caps.
- **Verification:** 2026-12-22, rustc 1.97.0: `cargo test --locked -p nxdb --tests --examples` (the CI command):
  lib 505 passed / 2 ignored, every integration suite passed, incl. `tests/body_gaps.rs` 3 / 3 (hostile input,
  forged rows, the cap, no control name in a report) and
  `tests/mcp_body_stores.rs::gap_tools_count_and_report_and_keep_the_gates`;
  `cargo clippy --locked -p nxdb --all-targets -- -D warnings` clean. Not a formal compliance assessment.

## 2026-12-22 — Public site: one validated list of sister sites, a public allow-list for repository links, fewer deployments
- **Type:** hardening and patch
- **CVE / CWE / advisory:** none. CWE-200 (links to non-public repositories), CWE-601 and CWE-918 (hosts on a fixed allow-list; the live check follows no redirect), CWE-183 (allow-list instead of deny-list), CWE-20 (strict manifest validation), CWE-79 (values escaped on output), CWE-400 (deployment allowance, request caps).
- **Severity:** not scored. No known exploit. The site was also served from the wrong folder, so the response headers in `site/vercel.json` (Content-Security-Policy, Strict-Transport-Security, X-Frame-Options and the others) were not sent; the pages themselves hold no inline script or style, and no exploit is known.
- **Affected:** `site/tools/{ecosystem.mjs,ecosystem.json,check-ecosystem.mjs,check.mjs,build.mjs}`, `site/vercel.json`, `site/assets/{site.css,lab/core.js}`, the generated pages, and the Vercel project setting Root Directory. No new third-party dependencies, so no CVE lookup was needed.
- **What changed:** every link between the NEXUS sites is written from `site/tools/ecosystem.json`, which is validated before use (https only, host on a fixed list, repository on a public allow-list, relative paths without `..`, unknown keys refused, 64 KB cap). `check.mjs` now fails on a link to a page a sister site does not promise and on a link to any repository of the project account that is not on the allow-list. `vercel.json` deploys only `main` and `site-preview/...` branches and skips deployments that change nothing under `site/`. The Vercel project now serves `site/` as its root, so the headers apply.
- **Why it is secure now:** repository links are denied by default (NIST AC-3); the manifest is the single checked input for cross-site links (NIST SI-10); unfinished work branches no longer get a public preview copy and cannot use up the deployment allowance that a security fix would need (NIST SC-5). No control was removed: the Content-Security-Policy and the other headers are unchanged.
- **Accepted risk:** the three shared files are copies in four repositories and can drift; the command page gives the checksum comparison. Whether a deployment skipped by `ignoreCommand` counts toward Vercel's daily limit is not documented; the branch rule does not depend on it.
- **Verification:** `node site/tools/build.mjs` (296 pages), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site database` (0 problems); labs opened in headless Chromium at 1366 and 390 pixels wide. The live header check is recorded here once the next deployment is up.

## 2026-12-22 — Accessibility counts are structure-only and bounded (NXDB-58.W7 / ENW-30)
- **Type:** hardening (new optional field)
- **CVE / CWE / advisory:** none. CWE-20 (counts checked against the tree they describe), CWE-359 / CWE-200 (no
  screen text can ride with the counts), CWE-190 (sums cannot overflow).
- **Severity:** not scored.
- **Affected:** `crates/nxdb/src/body_atlas.rs`, `body.rs`, `mcp_body.rs`, `bin/nxdb.rs`.
- **What changed:** the atlas keeps four numbers per tree state (controls, unlabeled, unreachable, reachability
  reported) and answers per-app sums (`nxdb body a11y`, MCP `atlas_a11y`).
- **Why it is secure now:** the counter reads only a node's role, whether its name is blank and the optional
  `focusable` flag, after the tree passed the existing depth and 20,000-node caps; nothing but the four numbers is
  stored or returned, and state ids are the existing hashes. A record or checkpoint whose counts are impossible
  (more controls than nodes, parts above the whole, counts on a picture state) is refused on write, on every
  journal replay and on checkpoint load. `unreachable` is counted only among controls whose reachability was
  reported, and `reach_reported` says how many those are, so "never measured" cannot pass as "all reachable" in a
  published gap report. Older `nxdb` builds refuse the new field instead of dropping it (fail closed).
- **Verification:** `cargo test -p nxdb` (2026-12-22): lib 502 passed / 2 ignored incl.
  `a11y_counts_from_structure`, `a11y_records_are_bounded` (forged records and a forged checkpoint refused);
  `tests/body_faculties.rs::a11y_counts_per_screen_state` (no screen text beside the counts in the journal);
  `tests/mcp_body.rs`. Not a formal accessibility or compliance assessment.

## 2026-12-22 — Skill intent tags are allow-listed and signed (ENW-29)
- **Type:** hardening (new optional field)
- **CVE / CWE / advisory:** none. CWE-20 (intent from a fixed 14-word menu with no pay, send, publish, delete or
  credential word), CWE-345 (the tag is inside the skill export's SHA-256 and the pack's signed segments).
- **Severity:** not scored.
- **Affected:** `crates/nxdb/src/body_skills.rs`, `body.rs`, `mcp_body.rs`, `bin/nxdb.rs`.
- **What changed:** skills may carry an intent word; it is checked on compile, import, every journal replay and
  checkpoint load; untagged skills, exports and packs are unchanged.
- **Why it is secure now:** a peer cannot relabel a skill without breaking its digest; an off-menu word is refused
  (`bad_intent`), so a tag can never claim an irreversible intent (ENW-12).
- **Verification:** `cargo test -p nxdb` all suites pass; `tests/body_pack.rs` `enw29_intent_tag_in_packs` (import,
  byte-identical re-export, tampered tag `digest_mismatch`, `pay` refused, `Body::verify`).

## 2026-12-22 — A guessed stand-in control can never press an irreversible action (ENW-34)
- **Type:** hardening (new feature)
- **CVE / CWE / advisory:** none. OWASP LLM06 (excessive agency), CWE-20, CWE-400.
- **Severity:** not scored.
- **Affected:** `crates/nxdb/src/body_resolve.rs` (new), `body.rs` (`skill_resolve`), `mcp_body.rs` (`skill_resolve`).
- **What changed:** when a skill step's control is missing, the body may pick a similarly named control. It answers
  `stop` when the missing step or the best candidate names an irreversible action (the ENW-12 verb list shared with
  P2P-AI), `ask_model` below similarity 0.6 or without a 0.15 lead over the runner-up, and only matches the same
  role. Input capped at 512 selectors of 256 bytes without control characters. The pick changes only the in-memory
  run, never the journaled skill or its digest; the MCP tool needs `--allow-write`.
- **Why it is secure now:** a wrong guess cannot send, pay or delete; an unsure guess is never pressed (NIST SI-10);
  the screen check after every step still ends a run that went somewhere else.
- **Verification:** `cargo test -p nxdb --lib` 500 pass; `tests/body_skills.rs` 9 / 9 (vector: 156 picked, 0 wrong,
  1 stopped); `tests/mcp_body.rs` 4 / 4.

## 2026-12-22 — Free-disk floor enforced on Windows instead of refusing every growth
- **Type:** patch
- **CVE / CWE / advisory:** none (CWE-636, CWE-158, CWE-400 considered)
- **Severity:** low (availability: the control failed closed, so it blocked work rather than allowing harm)
- **Affected:** crates/nxdb/src/growth_caps.rs (`free_disk_bytes`), Windows builds only
- **What changed:** Windows reads free space with `GetDiskFreeSpaceExW` (UTF-16 path, NUL-terminated; a path with an
  embedded NUL is refused rather than shortened); any failure returns None and a set floor refuses as before.
- **Why it is secure now:** the owner's free-disk floor (NIST SC-5, CWE-400) is now checked on Windows rather than
  replaced by a blanket refusal; fail-closed behaviour on errors is kept (CWE-636).
- **Verification:** `cargo test --lib -p nxdb growth_caps` 4/4 on Linux; Windows cross-check of lib + tests clean;
  PC rerun of `tests/nxdb47_lineage_real.rs` queued (PC-NXDB-47-1/2 as shipped).

## 2026-12-22 — Network records: adverts, consensus, witnessed done, reputation (NXDB-58.W2/W3/W5/W13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-294, CWE-345, CWE-347, CWE-359, CWE-770, OWASP LLM06
- **Severity:** new opt-in surface, no known vulnerability; no CVSS
- **Affected:** `body_directory.rs`, `body_witness.rs`, `body_reputation.rs`, `serve_consensus.rs`, `serve_embodied.rs`, `serve.rs`, `serve_witness.rs`, `body_done.rs`, `body.rs`
- **What changed:** new routes behind `--embodied` / `--packs`; a done rule that needs a second machine's signed verdict; a
  score that counts a receipt only with a log inclusion proof and only once. Two faults of the P2P-AI gateway were found
  while matching it and are not repeated here: a list reported as agreed that nobody published, and one logged receipt
  counted for many tasks.
- **Why it is secure now:** signatures over exact or rebuilt bytes, checked again by the reader; caller claims about
  witnesses dropped; nothing below k publishers; admin-only reporting (NIST AC-3, AC-6, AU-10, CM-7).
- **Verification:** `cargo test -p nxdb --tests --examples`, clippy `-D warnings`, `cargo audit`, gitleaks (2026-12-22, all
  pass); shared vector also checked by P2P-AI Go tests. Accepted risk: distinct keys can be one person (Sybil), so both
  consensus and score are signals, never trust.

## 2026-12-22 — Soft-metadata merge allow-list and `nxdb lineage` CLI
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-682, CWE-345, CWE-400 considered)
- **Severity:** none known; opt-in feature
- **Affected:** crates/nxdb/src/lineage.rs (`merge_linear_with`, `soft_metadata_diff`), crates/nxdb/src/bin/nxdb.rs
- **What changed:** a merge may now accept sources that differ in metadata, but only in two allow-listed keys (chat
  template, `<arch>.context_length`), only when the operator passes `--soft-metadata`, and the keys are recorded in
  the lineage; tokenizer, rope and shape keys still refuse. The CLI export refuses a rebuild that differs from the
  recorded SHA-256; growth caps and the free-disk floor are flags with the safe defaults.
- **Why it is secure now:** allow-list over deny-list (CWE-20): blended weights are never read with another model's
  tokenizer or geometry (CWE-682); audit trail in the lineage record (NIST AU-3); integrity on export (NIST SI-7).
- **Verification:** `cargo test --lib -p nxdb lineage` 7/7 (new test with malicious look-alike keys); real merge of
  Qwen2.5 0.5B base + Instruct F16 (kinship 0.9975) and export equal to the recorded SHA-256.

## 2026-12-22 — Shared skills may not pay, send, publish, delete or touch credentials (NXDB-58.W12)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-636 (fail closed); OWASP LLM06 (excessive agency)
- **Severity:** none known exploited; closes a gap where an NXDB body imported or served a pack skill the P2P-AI gateway refuses
- **Affected:** `crates/nxdb/src/body_pack.rs` (`import`), `crates/nxdb/src/serve_packs.rs` (`publish`), `serve.rs` status map
- **What changed:** a skill step whose target's visible name contains an irreversible verb is skipped at import and refuses the whole pack on `nxdb serve --packs`; an unreadable skills segment fails closed (`bad_pack`). Bounded: at most 4,096 skills, 512 steps, 32 words per label.
- **Why it is secure now:** the same deny list and matching as the P2P-AI gateway, pinned by a shared vector in both repos, so no path admits a replayable irreversible step; executors and remote hands keep their own reversibility checks (defence in depth).
- **Verification:** `cargo test -p nxdb --test body_pack` (10 pass), Go `go test ./embodiedpack/ -run TestNXDB` (pass), full `cargo test -p nxdb --lib`.

## 2026-12-22 — Automatic adapter picks need a confident margin (NXDB-41)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (ratio input), none otherwise
- **Severity:** none (accuracy/safety of automatic choice; no vulnerability)
- **Affected:** `crates/nxdb/src/imagegen.rs` (`AdapterTable::pick_confident`, `CONFIDENT_RATIO`)
- **What changed:** an adapter applied without the person choosing it can now require a score at least 1.5x the runner-up's; on real prompts the plain pick applied a wrong adapter more often than a right one. NaN or ratios below 1 are treated as 1. The research fetcher reads only safe-for-work models (nsfwLevel 1), uses the default TLS verification, caps sizes and prints counts only; the fetched prompt set is not committed.
- **Why it is secure now:** fail-safe default (no adapter = base model) when the choice is uncertain; input checks per CWE-20.
- **Verification:** `cargo test -p nxdb --lib imagegen` (6 pass); `nxdb41_adapter_routing_real` on the 2026-12-22 set (numbers in research/nxdb41-42-image-vision.md).

## 2026-12-21 — Relevance floor applies to exact documents
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400; OWASP LLM01 (less unrelated retrieved text)
- **Severity:** low; no CVSS
- **Affected:** `crates/nxdb/src/compose.rs` (`compose`, floor filter)
- **What changed:** documents found by a run of question words no longer skip the `min_overlap` floor.
- **Why it is secure now:** fewer unrelated, possibly hostile passages reach the model per turn and prompt time is
  bounded better (NIST SC-5, SI-10).
- **Verification:** `cargo test --lib -- compose::tests` 12 passed; study script seeds 61/62 (no hit lost).

## 2026-12-21 — Compose relevance floor (less unrelated text in prompts)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-20; OWASP LLM01 (less unrelated retrieved text) (none filed)
- **Severity:** low
- **Affected:** `crates/nxdb/src/compose.rs` (`min_overlap`, `dropped_irrelevant`), `bin/nxdb.rs` (`--min-overlap`)
- **What changed:** optional floor on shared content words for non-exact documents; range-checked 0..=1 (NaN
  refused) in `ComposeCfg::validate`.
- **Why it is secure now:** off-topic prompts carry far less store text (fewer tokens to process, less room for
  injected text) (NIST SC-5); bad values fail closed (CWE-20).
- **Verification:** `compose::tests::relevance_floor_drops_unrelated_documents_only`, study script, local CI.

## 2026-12-21 — Branch apply: content-addressed, preflighted store changes
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** CWE-345, CWE-20, CWE-400 (none filed); no new dependencies
- **Severity:** none known
- **Affected:** `crates/nxdb/src/branch_apply.rs` (new), `store_list.rs` (`texts_for_digests`), `bin/nxdb.rs`
  (`branch apply`)
- **What changed:** an apply plans against the store's verified catalog, finds every text it will teach by SHA-256
  in verified partitions of the target or `--from` stores, and refuses before any write on a missing text, a bad
  key, a repeated id or a repeated text in one topic; edits go through the store's own locked edit path; the result
  is re-read from a fresh open and compared (`matches`, exit 1 if not). Caps: 100,000 edits, 16 source stores.
- **Why it is secure now:** a commit file edited to name a forged text cannot get it into the store unless a
  verified store already holds that exact text (NIST SI-7); partial applies are reported, not hidden (NIST AU-6).
- **Verification:** `branch_apply::tests` (3), CLI round trip, local CI, Windows cross-check.

## 2026-12-21 — Query-time word variants: bounded and fail-closed
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** CWE-400, CWE-770 (none filed); no new dependencies
- **Severity:** none known
- **Affected:** `crates/nxdb/src/store_variants.rs`, `store.rs` (`QueryReport.variant`), `bin/nxdb.rs`
  (`store query --variants`)
- **What changed:** variant queries are capped (8 query words, 6 forms per word, at most 32 extra queries, CLI
  range-checked 0..32); a variant query with a router error or unreadable partitions is never used; a plain
  report with a router error is returned unchanged. Off by default.
- **Why it is secure now:** extra work per request is bounded (NIST SC-5, CWE-400); unverified data never reaches
  the answer (NIST SI-7).
- **Verification:** `store::variants` unit test, `tests/store_variants.rs` (found only with variants, cap clamped),
  local CI, Windows cross-check.

## 2026-12-21 — Per-chunk zstd compression (new dependency, decoder input checks)
- **Type:** hardening (new feature with its controls) + accepted risk
- **CVE / CWE / advisory:** CWE-409 (decompression bomb), CWE-345, CWE-20; no advisories for zstd 0.14.5,
  zstd-safe 8.4.0, zstd-sys 2.2.0+zstd.1.6.0 (OSV query and cargo-audit, 2026-12-21)
- **Severity:** none known
- **Affected:** `partition.rs` (`Codec`, `Frame`, `set_codec`, `frame_chunk`, manifest checks), `partition_map.rs`
  (refuses compressed segments), `store.rs` / `store_edit.rs` (`docs_codec`), `bin/nxdb.rs` (`store build
  --compress`), `Cargo.toml` (`zstd`, default features off)
- **What changed:** frames are hash-checked before decoding; decode output is capped at, and must equal, the chunk
  length; decoded chunks must match the existing chunk hashes; the manifest rules bound every frame; `codec` is a
  writer-only attribute covered by the partition root; unknown router `docs_codec` refuses the store open.
- **Why it is secure now:** no unverified decoded byte is ever returned (NIST SI-7); a frame cannot expand beyond its
  chunk (CWE-409); old readers fail closed on the new manifest field. Accepted risk: the C decoder parses frame
  bytes whose hash is in a manifest an attacker with write access could rewrite; legacy decoders compiled out,
  feature off by default.
- **Verification:** `partition::tests::compressed_segments_round_trip_and_refuse_tampering`,
  `compressed_manifest_rules_are_checked_at_open`, `tests/store_compress.rs` (raw vs compressed stores: same answers
  through build, teach, forget, compact; new partitions stay compressed; bad `--compress` values refused); local
  CI; Windows cross-check (zstd C build with mingw).

## 2026-12-21 — catdb bridge: authenticity from the store, not an unkeyed digest
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-1068 (claim did not match the control) (none filed)
- **Severity:** low (bridge manifests are local files; an edited one could show forged snippets)
- **Affected:** `crates/nxdb/src/catdb_bridge.rs`, `bin/nxdb.rs` (`catdb-bridge query --store`)
- **What changed:** new check of every manifest entry against the store's chunk-verified partitions; the module
  header no longer calls the plain SHA-256 manifest digest an authenticity control.
- **Why it is secure now:** with `--store`, a forged snippet with a recomputed digest is refused (NIST SI-7).
  Without `--store` only accidental corruption is caught, as now documented.
- **Verification:** `cargo test -p nxdb --lib -- catdb_bridge` (2 passed: the real manifest passes, an edited
  snippet with a recomputed digest is refused); local CI.

## 2026-12-20 — Topic guards: change log, child-safety lock, expiry
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-778 (insufficient logging), CWE-284, CWE-185 (incorrect regular matching) (none filed)
- **Severity:** medium (guards could be switched off with no record, child safety included)
- **Affected:** `crates/nxdb/src/adaptive_io_and_guards.rs`, `bin/nxdb.rs` (`topic-guard define | toggle`)
- **What changed:** hash-chained change log written before each save (fail closed); child-safety topic cannot be
  disabled and evaluates as on even if the file says off; optional disable expiry; whole-word matching.
- **Why it is secure now:** guard changes are attributable and tamper-evident (NIST AU-2, AU-9, AU-10, CM-3,
  AU-5); the owner's one locked guard (D10) holds here too; a temporary disable ends by itself.
- **Verification:** `cargo test -p nxdb --lib -- adaptive_io_and_guards` (5 passed: lock refused for define and
  toggle in any case/underscore form, hand-edited disabled child-safety still fires, expiry at the exact time, old
  files load, change log verifies); local CI and Windows cross-check.
- **Accepted risk:** still a word list (easy to word around); real policy stays with `guards.rs` detectors.

## 2026-12-20 — Export redaction: wider secret and PII coverage
- **Type:** patch
- **CVE / CWE / advisory:** CWE-200, CWE-522, CWE-532 (none filed)
- **Severity:** low today (the function has no caller yet), would be medium once an export path uses it
- **Affected:** `crates/nxdb/src/autopilot_redact.rs` (`redact_for_export`)
- **What changed:** reuses `lessons::text::scrub` (token prefixes, secret-named pairs, link credentials,
  high-entropy runs, Bearer / Basic) and adds any `Authorization:` / `Proxy-Authorization:` value, JWTs and IPv6
  (bare, bracketed, with port) on top of the old e-mail / IPv4 / PEM rules.
- **Why it is secure now:** the misses named by the audit are redacted, and one shared secret list keeps the lesson
  store and the export redactor from drifting (NIST SI-12, AU-3 privacy). Still best effort for unknown formats.
- **Verification:** `cargo test -p nxdb --lib -- autopilot_redact` (4 passed; the new test feeds fake values of
  every missed kind and checks none survives while ordinary text and host names do); gitleaks on the file: no leaks.

## 2026-12-20 — Serve audit log: hash chain and fail-closed writes
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-117, CWE-778 (insufficient logging), CWE-390 (error ignored) (none filed)
- **Severity:** medium for multi-user servers (log lines could be edited or dropped without notice)
- **Affected:** `crates/nxdb/src/serve.rs`, `audit_chain.rs` (new), `bin/nxdb.rs` (`serve-audit verify`)
- **What changed:** each audit line links to the SHA-256 of the line before; the line is written before the answer
  and a failed write answers 503; audit logs are opened (and their head loaded) before the first request; the head
  lock recovers from poisoning instead of panicking.
- **Why it is secure now:** edits, deletions and reordering inside the log are detectable (NIST AU-9, AU-10); no
  answer is sent that the log could not record (AU-5). Accepted limit: a cut-off end or a fully rewritten file needs
  the head recorded off-host (documented in `docs/features/network-server.md` section 6).
- **Verification:** unit tests `audit_chain::tests` (edit / delete / swap caught at the right line, legacy prefix
  continued, unchained line after chaining refused, write failure leaves the head unchanged) and the serve auth test
  now verifies the chain; local CI (tests, clippy -D warnings, cargo-audit, gitleaks) and Windows cross-check.

## 2026-12-20 — Zero-copy verified partition map (accepted risk: later file changes)
- **Type:** accepted risk
- **CVE / CWE / advisory:** CWE-367 (TOCTOU), CWE-345, CWE-125 (none filed)
- **Severity:** low for owner-only folders (an attacker who can write the folder can already replace the model)
- **Affected:** `crates/nxdb/src/partition_map.rs` (new), `partition.rs` (`leaf_hash_pub`), Cargo feature
  `Win32_System_Memory` of the already pinned `windows-sys =0.61.2`
- **What changed:** new read-only map (PROT_READ / PAGE_READONLY) that returns no byte of a chunk before its hash
  matched the manifest; every range is bounds- and overflow-checked against the segment.
- **Why it is secure now / accepted risk:** verification per chunk meets NIST SI-7. A map still shows changes made
  after verification, and a truncated file ends the process. Accepted for the caller's own owner-only folders only
  (documented in `docs/features/partitions.md` section 6); `recheck()` re-hashes verified chunks; shared or network
  folders keep the copying, verify-every-read paths.
- **Verification:** unit test `partition_map::tests::slices_equal_verified_reads_and_tampering_is_refused` (slices
  equal `read_range`, a flipped byte is refused, out-of-range and overflow refused); NXDB-61 bench in release;
  Windows cross-check of the crate; cargo-audit and gitleaks clean.

## 2026-12-20 — Vault: read-only commands no longer create a key
- **Type:** patch
- **CVE / CWE / advisory:** CWE-1188 (insecure default), CWE-320 (key management) (none filed)
- **Severity:** low (no disclosure; a wrong `--key-dir` could give one body two keys, and fields sealed with one
  would not open with the other)
- **Affected:** `bin/nxdb.rs` (`body vault list | forget | put`), `body_vault.rs` (`load_key`, `has_fields`)
- **What changed:** only a first `put` into a body without vault fields may create a key; everything else needs the
  existing key (`no_key`).
- **Why it is secure now:** one key per body, and no state change from a read-only command (NIST SC-12, CM-7).
- **Verification:** `tests/body_vault_cli.rs`: list on an empty key folder is refused and creates nothing; list,
  forget and put with another empty key folder are refused; a bad `--allow` names its forms; the value is never
  printed. Unit check `load_key_from` on an empty folder gives `no_key` with nothing created.

## 2026-12-20 — Signed safeguard evaluation reports
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-347, CWE-367 (none filed)
- **Severity:** none (new capability)
- **Affected:** `crates/nxdb/src/safeguard_signing.rs` (new), `bin/nxdb.rs` (`safeguards` flags, `safeguards
  verify`), `sign.rs` (`write_new_file`)
- **What changed:** safeguard reports can be signed (Ed25519, domain-separated, length-prefixed message) together
  with the SHA-256 of their inputs, and verified with deny-by-default trust, revocation-first and future-time checks.
  A rows file that changes during the report is refused.
- **Why it is secure now:** a safeguard verdict passed between people or systems can be checked for origin and
  integrity (NIST SI-7, AU-10, SP 800-57 key revocation). Before this it was plain JSON that anyone could edit.
- **Verification:** unit test covering 8 field edits, a changed input, an unknown role, revoked, untrusted and
  future keys, shape refusals and an oversized file; CLI process test (card and data sign + verify, no-clobber
  `--out`, deny by default, no dataset text in the signed file); local CI gates.

## 2026-12-20 — Body vault key sealed to the OS user (DPAPI) or the TPM (systemd credential)
- **Type:** hardening (+ accepted risk)
- **CVE / CWE / advisory:** CWE-312, CWE-522, CWE-59, CWE-226 (none filed)
- **Severity:** none (no defect; reduces the impact of a copied key folder)
- **Affected:** `crates/nxdb/src/keyseal.rs` (new), `body_vault.rs` (`load_or_create_key[_from]`), `Cargo.toml`
  (windows-sys feature `Win32_Security_Cryptography`; same pinned version, no new crate)
- **What changed:**
  - Windows: vault keys are DPAPI-sealed and never written in clear. Existing clear keys are migrated: sealed,
    re-opened to check, and only then removed. The OS plaintext buffer is zeroed before it is freed.
  - Linux services: a TPM-sealed systemd credential is read first.
  - A sealed file that does not open, or a bad credential, is an error, never a silent new key.
- **Why it is secure now:** a copied key folder no longer decrypts the vault on another Windows account or machine,
  and a Linux service's key can be bound to the TPM. This applies NIST SC-12 / SC-28.
- **Accepted risk:** Linux and macOS without a credential keep the 0600 clear key file (as before).
- **Verification:** body_vault and keyseal tests run on Linux (4 tests); the Windows cross-check
  (`--target x86_64-pc-windows-gnu`) compiles clean. The Windows DPAPI run itself is PC check NXDB-PC-24 (open).

## 2026-12-20 — Release SBOM, signed build provenance, reproducible binaries
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-494, CWE-829 (none filed)
- **Severity:** none (supply-chain transparency; no defect)
- **Affected:** `.github/workflows/release.yml`, `docs/commands/ci.md`
- **What changed:** each release binary now ships with:
  - a CycloneDX SBOM;
  - a Sigstore-signed SLSA v1 provenance attestation, made with the upload job's OIDC identity (only that job has
    `id-token` / `attestations` write);
  - a build with the pinned toolchain and reproducible flags.
- **Why it is secure now:** a user can check that a binary came from this repository's workflow at a given commit
  (`gh attestation verify`), what crates it contains, and rebuild it bit for bit. This applies NIST SP 800-218 PS.2 /
  PS.3, SP 800-161 and SLSA build L2. It is not L3: the hosted runner is not an isolated builder.
- **Verification:** two local release builds in different folders gave the same SHA-256 (`63049fc7...`), with no
  build paths in the binary. The SBOM was byte-identical across runs. cargo-cyclonedx 0.5.10 had no OSV advisories
  on 2026-12-20. The workflow YAML parses. The attestation step only runs on a tag push, so it is not yet observed
  on GitHub.

## 2026-12-20 — Per-tenant isolation and quotas for `nxdb serve`
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-639, CWE-770, CWE-400, CWE-256, CWE-732, CWE-208 (none filed)
- **Severity:** none (new capability; the single-root server had no tenant boundary to break)
- **Affected:** `crates/nxdb/src/serve_tenants.rs` (new), `serve.rs` (`authenticate`, `tenant_route`, `store_route`,
  per-slot store cache, `AuditEntry.tenant`), `bin/nxdb.rs` (`serve --tenants`, `serve-tenants digest|check`)
- **What changed:** one server can now host several tenants. A tenant token is bound to one canonical folder that
  overlaps no other tenant's folder and not the server root. The folder is chosen by the token, not the request.
  Each tenant has quotas (per minute, bytes per hour checked before sending, in flight) and its own audit log.
  Tenants get 403 on server-wide routes. The tenants file stores token digests and is refused when others can write
  it.
- **Why it is secure now:** NIST AC-3 / AC-4 / AC-6 (enforced per-token information flow, least privilege), SC-5
  (resource sharing bounded per tenant), AU-2 / AU-9 (per-tenant audit trail), IA-5 (no plaintext tokens stored;
  constant-time digest match over all principals).
- **Verification:** the end-to-end test runs 3 stores and 4 tokens over loopback. It checks:
  - every token sees only its own passages, focal context and partitions;
  - an admin tenant token gets 403 on all 4 server-wide routes;
  - the 1 KiB byte quota gives 429 while the other tenant is unaffected;
  - each tenant's audit log has only its own lines.

  Unit tests cover 15 hostile or mistaken files (overlap, `..`, server root, duplicate digests, server token reuse,
  unknown keys, out-of-range quotas, group-writable file) and quota windows. A CLI process test covers
  `serve-tenants`. Local CI: tests, clippy `-D warnings`, cargo-audit, gitleaks.

## 2026-12-20 — Mutation fuzzing of every untrusted file format in CI
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-125, CWE-400, CWE-835, CWE-345 (none filed)
- **Severity:** none (test coverage; no defect found)
- **Affected:** `crates/nxdb/tests/fuzz_untrusted_bytes.rs` (new); exercises `partition.rs`, `store*.rs`, `body*.rs`,
  `sign.rs`, `key_rotation.rs`, `knowledge_branch.rs`
- **What changed:** a seeded, dependency-free mutation fuzzer now runs in the CI test gate. Properties: no panic on any
  mutated file; a partition that passes `verify_all` serves exactly its original segment bytes; a changed branch
  commit never reads back.
- **Why it is secure now:** NIST SA-11(8) dynamic analysis / SI-10 input validation are exercised on every push, not
  only by hand-written cases.
- **Verification:** 20,000 cases per format, 0 panics, 0 changed bytes served (70 s); in CI 3,700 cases in ~1.4 s.
  Observation: about 24 % of partition mutations land in unused padding or after the last segment and are accepted;
  the bytes served were checked equal to the originals in every such case.

## 2026-12-20 — CLI input caps enforced on the read, not a prior size check
- **Type:** patch
- **CVE / CWE / advisory:** CWE-367, CWE-400 (none filed)
- **Severity:** low (local operator input; a file growing during the read could exceed a memory cap); no CVSS scored
- **Affected:** `crates/nxdb/src/bin/nxdb.rs` (`read_json_file`, `read_small_json`, `engram put @file`)
- **What changed:** one helper `read_capped_bytes` reads through `take(cap + 1)` and refuses anything longer.
- **Why it is secure now:** the cap bounds the bytes actually read from the open handle (CWE-367 / CWE-400).
- **Verification:** `cargo test -p nxdb --tests --examples` 571 passed (incl. `fullstack_cli_persistence` engram
  @file path); clippy `-D warnings` clean.

## 2026-12-20 — Signing-key rotation with dual-signed statements and retired keys
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-347, CWE-732, CWE-367 (none filed)
- **Severity:** none (new capability; no CVSS)
- **Affected:** `crates/nxdb/src/key_rotation.rs` (new), `sign.rs` (`write_new` now crate-visible), `nxdb key rotate`,
  `nxdb verify --rotation`
- **What changed:** operators can rotate the partition signing key without re-issuing every trust list: the old and
  new keys both sign a statement; verifiers trusting the old key accept the new one and refuse the old key's later
  signatures. The old private key file is destroyed by an atomic rename of the new key (written 0600 / owner-only ACL
  first). A statement from an untrusted or revoked key changes nothing (fail closed).
- **Why it is secure now:** NIST SP 800-57 Part 1 (cryptoperiod end, key transition, key destruction), NIST SC-12,
  CWE-345/347 (both signatures checked), CWE-732 (owner-only key), CWE-367 (no-clobber statement publish).
- **Verification:** `cargo test -p nxdb --lib key_rotation` 3/3 (retire, chain, forged successor, revoked, future
  time, no key, no overwrite); `cargo test -p nxdb --test key_rotation_cli` 1/1; clippy `-D warnings` clean.
  Accepted risk: signing times are signer-chosen, so a compromised key needs revocation, not rotation (documented).

## 2026-12-20 — Knowledge branch repositories verify every commit they read (UNXDB-1)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-22, CWE-362, CWE-367, CWE-400, CWE-59 (none filed)
- **Severity:** none (new feature; no CVSS)
- **Affected:** `crates/nxdb/src/knowledge_branch.rs`, `nxdb branch` in `src/bin/nxdb.rs`, `Store::doc_digests`
- **What changed:** commits are content-addressed and re-hashed on every read (an edited file is refused); names,
  keys and ids are allow-listed before they become paths; reads capped through `take`; refs change under an exclusive
  lock with compare-and-swap; temp-file + sync + rename writes; 0700/0600 on Unix; a store snapshot refuses a
  partition that fails its check.
- **Why it is secure now:** NIST SI-7 / CWE-345, CWE-22, CWE-362, CWE-367/400, NIST AC-3/AC-6.
- **Verification:** `cargo test -p nxdb --lib knowledge_branch` 5/5 (tamper, hostile names, lock, conflicts);
  `cargo test -p nxdb --test branch_cli` 1/1; clippy `-D warnings` clean.

## 2026-12-20 — CI supply-chain, secret and zero-warning gates; release token narrowed
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-829, CWE-494, CWE-532, CWE-540 (none filed)
- **Severity:** none (process hardening; no CVSS)
- **Affected:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.gitleaksignore`
- **What changed:** CI gained clippy `-D warnings`, `cargo audit --deny warnings` (cargo-audit 0.23.0) and gitleaks
  8.30.1 (download SHA-256 checked, `--redact`) over full history and the working tree; tests now cover integration
  tests and examples. Every action is pinned to a commit SHA with `persist-credentials: false`. `release.yml` no longer
  grants `contents: write` to every job (only the asset upload job) and builds with `--locked`. Two reviewed gitleaks
  false positives (made-up test secrets in the `lessons_text.rs` scrub test) were added to `.gitleaksignore` with
  their reason.
- **Why it is secure now:** NIST AC-6 (least-privilege token), NIST RA-5 / SSDF RV.1 (dependency advisories block a
  merge), NIST SP 800-161 / CWE-829 (pinned third-party code), CWE-494 (tool integrity), CWE-532 (no secret printed).
- **Verification:** locally on this commit: `cargo test --locked -p nxdb --tests --examples` all pass (lib 454 + 2
  ignored); `cargo clippy -p nxdb --all-targets -- -D warnings` clean; `cargo audit --deny warnings` exit 0 (1,666
  advisories, 86 crates); gitleaks history and working tree "no leaks found".

## 2026-12-20 — Stored self-train adapters are read back only after signature checks (NXDB-48)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-400 (none filed)
- **Severity:** none (new read path; no CVSS)
- **Affected:** `crates/nxdb/src/selftrain.rs` (`read_generation`)
- **What changed:** the engine reads a generation's adapter bytes through one function that first verifies the log
  chain, the partition root named by the log, every chunk and the Ed25519 signature (deny by default: no trusted key,
  no bytes), then checks the size against the caller's cap before allocating.
- **Why it is secure now:** NIST SI-7 / CWE-345 (no unsigned or changed adapter reaches the model), CWE-400.
- **Verification:** `cargo test -p nxdb --lib selftrain` 3/3 (same bytes back; wrong key and small cap refused).

## 2026-12-20 — In-memory safetensors rebuild for the runtime (NXDB-41)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-345 (none filed)
- **Severity:** none (new read path; no CVSS)
- **Affected:** `crates/nxdb/src/safetensors.rs` (`StPartition::to_bytes`)
- **What changed:** the runtime can load a diffusion component from a partition without a temp file. The source size
  is checked against the caller's cap before the buffer is allocated; every chunk is hash-checked while copied; the
  whole result must equal the SHA-256 and size recorded at import, else an error and no bytes.
- **Why it is secure now:** integrity checked end to end (NIST SI-7), bounded allocation (CWE-400), fail closed.
- **Verification:** `cargo test -p nxdb --lib safetensors` 9/9 (round trip equals the source, cap refuses); engine
  unit test `nxdb_partition_component_loads_the_same_bytes` (flipped tensor byte refused).

## 2026-12-20 — Owner-only ACL keeps the jailed writer's AppContainer SID (NXDB-PC-22)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732 (permissions), CWE-459 (leftover temp file)
- **Severity:** no CVSS (availability bug in a new jail, no exposure); KEV n/a
- **Affected:** `crates/nxdb/src/winacl.rs`, `crates/nxdb/src/store_journal.rs` (Windows store writes in the
  NXDB-52b AppContainer)
- **What changed:** `restrict_to_owner` / `restrict_dir_to_owner` add a second ACE for this token's own
  AppContainer SID (`TokenAppContainerSid`) when the process runs in an AppContainer; a normal process still gets the
  single user ACE. A failed journal write or rename removes its temp file.
- **Why it is secure now:** no account is added: an AppContainer process must pass both the user check and the
  container check, and the container is the per-store jail itself (NIST AC-6). Taught text no longer lingers in a
  temp file after a refused edit.
- **Verification:** `cargo test -p nxdb` (lib 454 pass, all integration tests pass), Windows cross-check
  `cargo check -p nxdb --lib --tests --target x86_64-pc-windows-gnu` clean; behaviour on Windows = PC recheck of
  NXDB-PC-22.

## 2026-12-20 — Receipt-log witness and revocation mirror (NXDB-58.46/47)
- **Type:** hardening (new routes, off unless a master key is pinned)
- **CVE / CWE / advisory:** none; designed against CWE-345, CWE-347, CWE-294, CWE-400, CWE-636; NIST AU-9/AU-10/SI-7
- **Severity:** not scored (new feature)
- **Affected:** `crates/nxdb/src/serve_witness.rs` (new), `serve.rs`, `serve_packs.rs`, `bin/nxdb.rs`, `.gitleaksignore`
- **What changed:** admin-posted master tree heads are kept only when signed by the pinned key and proven consistent
  with the held head (RFC 9162); rollbacks and split views are refused; history is append-only. Revocation lists are
  kept only when signed by the pinned key and strictly newer, and served byte for byte; clients re-verify both. The
  8 MiB body for a list is granted only to an admin token, checked before the body is read.
- **Why it is secure now:** a master that rewrites its receipt log is detected by the witness; a stale or forged list
  cannot replace a newer one. **Accepted:** `.gitleaksignore` lists the receipt-log vector's `log_key` (a test public
  key, flagged as generic-api-key). A gitleaks finding in `crates/nxdb/src/lessons_text.rs:385` belongs to another
  thread's file and is not changed here.
- **Verification:** `cargo test -p nxdb --lib` 453 passed (`serve_witness::tests::*`,
  `serve::tests::witness_routes_end_to_end`); Windows lib + tests check clean; gitleaks on tests/data clean with the
  ignore file.

## 2026-12-20 — Signed replay votes on the pack commons (NXDB-58.40, EMB-41/42)
- **Type:** hardening (new route set, built with its controls)
- **CVE / CWE / advisory:** none; designed against CWE-294, CWE-347, CWE-359, CWE-770, CWE-636
- **Severity:** not scored (new feature, only with `--packs`)
- **Affected:** `crates/nxdb/src/serve_votes.rs` (new), `serve.rs`, `serve_packs.rs`, `bin/nxdb.rs`
- **What changed:** votes are Ed25519-signed over a domain-separated message; one per key, pack and version; newer
  replaces, older refused; 30-day / 5-minute time window; publisher cannot vote on its own pack; 120 votes per token
  per hour; caps per pack and in all; warnings only at k >= 3 distinct voters (default 5); votes file written
  owner-only through temp + rename, a damaged file fails closed.
- **Why it is secure now:** votes cannot be replayed, inflated by resending or forged (CWE-294, CWE-347); voter keys
  are never shown (CWE-359). **Accepted risk:** a key costs nothing to make, so many keys can still sway a score
  (Sybil); scores are advice and nodes still check every replayed step on the live screen (ENW-R4).
- **Verification:** `cargo test -p nxdb --lib` 449 passed (`serve_votes::tests::*`, extended
  `serve::tests::pack_commons_publish_list_fetch`); Windows lib + tests check clean.

## 2026-12-20 — Pack commons on nxdb serve (NXDB-58.40)
- **Type:** hardening (new network surface, built with its controls)
- **CVE / CWE / advisory:** none; designed against CWE-345, CWE-347, CWE-22, CWE-59, CWE-400, CWE-444, CWE-732
- **Severity:** not scored (new feature, off by default)
- **Affected:** `crates/nxdb/src/serve_packs.rs` (new), `crates/nxdb/src/serve.rs`, `crates/nxdb/src/bin/nxdb.rs`
- **What changed:** `--packs` adds publish (admin) / list / fetch routes for signed body packs. Publish verifies
  signatures (v2 needs both Ed25519 and ML-DSA-65), head, Merkle root and every segment, honours `NEXUS_REQUIRE_PQ`,
  stores under the SHA-256 of the bytes (owner-only, temp file + rename); fetch re-hashes; the client re-verifies
  against the reader's own trusted keys. The larger 4 MiB body cap is granted only after the admin token is checked
  in the parser; a repeated `Content-Length` is refused (smuggling). A reader token can be set from the environment
  only (`NXDB_SERVE_READER_TOKEN`, CWE-214).
- **Why it is secure now:** deny by default (NIST AC-3, AC-6), integrity end to end (SI-7), bounded resources
  (CWE-400); the server is not a trust anchor, so a compromised server can withhold but not alter or forge packs.
- **Verification:** `cargo test -p nxdb --lib` 447 passed (new: `serve::tests::pack_commons_publish_list_fetch`,
  `serve_packs::tests::publish_list_get_and_refusals`); clippy clean on the touched files; Windows lib + tests check
  (`x86_64-pc-windows-gnu`) clean.

## 2026-12-20 — Store journals owner-only (NXDB-PC-18 finding)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732 (incorrect permission assignment)
- **Severity:** not scored; local only: another signed-in account on the PC could read or change a store's edit
  history (taught text) because `edits.journal` inherited the folder ACL (Authenticated Users: Modify)
- **Affected:** `crates/nxdb/src/store_journal.rs` (`NewFile::create`), every store journal created before this
- **What changed:** new journals are created with mode 0600 (Unix) and, on Windows, get one owner-only ACE via
  `winacl::restrict_to_owner` before data is written; if that fails the journal is not written (fail closed).
  Appends reopen the same file and keep its ACL. A journal made before this fix stays as it was until the next fold
  or compaction replaces it (`nxdb store compact` does it at once).
- **Why it is secure now:** same control as lessons and key files (NIST AC-3, AC-6; CWE-732).
- **Verification:** unit test asserts mode 0600 on Unix; `cargo test -p nxdb --lib` 445 pass; Windows recheck queued
  as NXDB-PC-18b.

## 2026-12-19 — Cross-language pack vectors and hybrid federation heads (NXDB-58.40)
- **Type:** hardening (verification coverage)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-757 (downgrade by stripping post-quantum fields)
- **Severity:** none (no vulnerability fixed)
- **Affected:** `crates/nxdb/tests/{body_pack.rs,data/nxdb-pack-vectors.json}`; P2P-AI `embodiedpack` tests and gateway `embodied_federation.go` (branch `claude/project-thread-qfx7ch`)
- **What changed:** a shared NXDB pack vector (v1 and hybrid v2) is now verified by both the Rust and the Go reader;
  P2P-AI federation heads keep the three post-quantum fields together so a relay cannot strip them and pass a
  hybrid pack off as Ed25519-only.
- **Why it is secure now:** both readers must agree on the same signed bytes (NIST SSDF PW.8 testing; FIPS 204
  ML-DSA-65 with Ed25519, NIST SC-13); partial post-quantum sets are refused (fail closed). The vector holds public
  keys only.
- **Verification:** `cargo test -p nxdb --test body_pack` 8/8 pass; P2P-AI HistoryTest 2026-12-19_202055Z gateway
  pass, 202049Z nodes (change tests pass; one pre-existing lab gitleaks test fails on main too).

## 2026-12-19 — Swarm pack import into an NXDB body only through a non-tool writer method (NXDB-58.15)
- **Type:** hardening (new input path with its controls)
- **CVE / CWE / advisory:** none; CWE-22, CWE-20, CWE-88, CWE-345, CWE-347, CWE-117, CWE-400; OWASP LLM06
- **Severity:** none (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/{mcp.rs,mcp_body.rs,bin/nxdb.rs}`; nexus-engine `crates/nexus-runtime/src/{embodb_share.rs,embodb_nxdb.rs}`
- **What changed:** the runtime's swarm share can import peers' packs into an NXDB body. Because the runtime's
  `nxdb mcp --allow-write` helper holds the body's writer lock, the import goes through it, via a JSON-RPC method
  that exists only with `--pack-inbox DIR` and is never a tool (not listed, not reachable by `tools/call`), so a
  model driving the MCP session cannot import packs. The method takes only a bare `<64 lower hex>.pack` name inside
  the canonical inbox (no paths), at most 1,000 trusted keys of 64 hex, a boolean `require_pq`; unknown parameters
  are refused. The pack is verified in full again by `body_pack::import` (both signatures, trusted publisher, every
  digest, Merkle root, every row, peer counts capped at 3). Each import or refusal writes one JSON audit line with
  the publisher key or a fixed code. Export for sharing runs `nxdb body pack export --out -` in the runtime's
  read-only jail; app names that start with `-` are never passed as arguments.
- **Why it is secure now:** deny by default and least privilege (NIST AC-3, AC-6, CM-7), integrity checks before
  use (NIST SI-7, SI-10), audit of imports (NIST AU-2), no path from the wire (CWE-22).
- **Verification:** `cargo test -p nxdb --test body_pack` (7 pass, incl. the method's refusals); nexus-engine
  `tests/embodb_swarm_lab_nxdb.rs` over the real swarm transport (pass; HistoryTest run in nexus-engine).

## 2026-12-19 — Signed embodied packs: hybrid signatures, deny-by-default trust, capped peer evidence (NXDB-58.14)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-757, CWE-636, CWE-400, CWE-359, CWE-732, CWE-59, CWE-367,
  CWE-209, CWE-532
- **Severity:** none (no vulnerability fixed; new input path for untrusted pack files)
- **Affected:** `crates/nxdb/src/{body_pack.rs,body_atlas.rs,body.rs,bin/nxdb.rs}`, `crates/nxdb/Cargo.toml`
  (new dependency aws-lc-rs =1.20.0 / aws-lc-sys 0.48.0, plus build crates cmake 0.1.58, dunce 1.0.5, jobserver
  0.1.35, pkg-config 0.3.34, getrandom 0.4.3, r-efi 6.0.0; OSV queries 2026-12-19 returned no advisories)
- **What changed:** pack files from peers are verified before any use. Signatures are checked over the exact head
  bytes before it is parsed: in a hybrid pack both Ed25519 and ML-DSA-65 (FIPS 204) over a message naming both keys
  and the format domain. A partial post-quantum field set is malformed. `NEXUS_REQUIRE_PQ` refuses Ed25519-only packs
  (unknown values count as on). The publisher must be listed (deny by default). Then the head (format, order, Merkle
  root, no future time) and every segment present are checked, and v2 items (values guard, signed sharing consent).
  The atlas is checked in full before the first write. Peer counts are capped at 3, local counts win, and peer data
  is never re-exported. A state id held for another app refuses the pack. Caps are checked before work. Key files
  are owner-only from creation, never overwritten; links, wider modes, foreign owners and key folders inside the
  body are refused. Export and import are CLI actions for the person, not MCP tools.
- **Why it is secure now:** authenticity and integrity per NIST SI-7 / SC-13 with a post-quantum signature (CNSA 2.0
  readiness); NIST AC-3 deny by default; NIST SC-12 key handling; bounded parsing (ASVS V5.1).
- **Verification:** `cargo test -p nxdb --test body_pack` 6 passed (tampered head, segment and signature; stripped,
  partial and substituted pq fields; untrusted key; future head; collisions; key modes; `key_in_body`; the embodb
  vector); `cargo test -p nxdb --lib` 445 passed; clippy clean on the changed files; cross-check with nexus-embodb
  (seeds 59-61, research/nxdb58-packs.md).

## 2026-12-19 — Compact partition layout stays bound by the root (NXDB-58.33c)
- **Type:** hardening
- **CVE / CWE / advisory:** none (design guards against CWE-20 improper input validation and CWE-354 improper
  validation of integrity check value)
- **Severity:** none (no vulnerability; format change)
- **Affected:** `crates/nxdb/src/partition.rs`, `crates/nxdb/src/body.rs` (format `nxdb-embodied-v12`)
- **What changed:** partitions may place segments on smaller boundaries (64..=4096 bytes). The alignment is a
  manifest attribute covered by the partition root; it must be a power of two in that range written in canonical
  decimal, and every segment offset is checked against it. `finish` always writes the attribute that matches the
  layout actually used, so a caller cannot record one layout and write another. Files without the attribute keep the
  4096 rule unchanged. A manifest that does not fit the tight reserve is refused and the temp file removed (CWE-459)
  before the body writes the roomy layout.
- **Why it is secure now:** a changed or forged alignment breaks the root (NIST SI-7 integrity), and any offset off
  the recorded boundary is refused as damage before data is read (ASVS V5.1 input validation).
- **Verification:** `cargo test -p nxdb --lib` (partition::compact_alignment_round_trips_and_is_checked: wrong,
  non-canonical and out-of-range values, misaligned offsets; body::small_checkpoints_are_compact_and_still_verify),
  12 body/MCP integration test files, clippy -D warnings.

## 2026-12-19 — Bounded body history keeps the chain verifiable (NXDB-58.33b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400 (unbounded growth), CWE-662 (crash consistency), CWE-359 (retention)
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb/src/body.rs (`trim_keep`, `set_history_keep`, `cut_history`), bin/nxdb.rs (`body trim --keep`)
- **What changed:** a writer can keep only the recent part of its journal. The cut replays the base to the first kept
  record (under the faculty rules), writes that state as a new base, copies the kept records byte for byte into a
  new journal and only then rewrites the checkpoint and removes the old files, so a crash at any step leaves a body
  that opens. The kept records are not rewritten: every open and `nxdb body verify` re-check their hash chain from
  the new base's head. Older moments answer `history_trimmed`. Off by default (full history is kept).
- **Why it is secure now:** integrity of what is kept (NIST SI-7), bounded storage (NIST SC-5, CWE-400), and a way
  to stop keeping old personal records the person no longer wants (data minimisation, CWE-359).
- **Verification:** `cargo test -p nxdb --offline --test body_history_keep` 2/2 (state equal, verify passes, recent
  moment readable, writes and reopen after a cut, policy bound); stores bench seeds 59-61 answers equal with
  `--history-keep 65536`.

## 2026-12-19 — Voice identities need the speaker's signed consent on every use (NXDB-58.7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-359, CWE-400, CWE-190
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb/src/body_voice.rs, mcp_body.rs (`vox_check`)
- **What changed:** voice bank on the body. A voice is added only with a consent record signed by the speaker's
  Ed25519 key (ring =0.17.14); every authorize, measure and fit re-verifies the signature over the canonical terms,
  the requested use and the expiry, so an edited stored record cannot widen consent (tested); a renewal under
  another key is refused. Only pitch statistics are stored, never audio (tested by scanning the body folder).
  Scores are size- and range-checked before any work. `revoke` deletes the voice in one journal record; the old
  record stays in history until `Body::trim` (documented). `vox_check` is off unless the operator names `voice`.
- **Why it is secure now:** authorization bound to a signature the user cannot forge (NIST AC-3, SI-7, FIPS 186-5
  EdDSA), data minimisation (CWE-359), resource limits (NIST SC-5).
- **Verification:** `cargo test -p nxdb --offline --test body_voice` 8/8, `--test mcp_body_stores` 3/3, lib tests
  pass, clippy `-D warnings` clean; stores bench seeds 59-61 equal to nexus-embodb. No new dependency.

## 2026-12-19 — serve.rs streams the /meta partition hash to bound memory
- **Type:** patch (hardening)
- **CVE / CWE / advisory:** none; CWE-400 (uncontrolled resource consumption), CWE-190 (integer overflow); NIST SC-5
- **Severity:** no CVSS assigned (authenticated-reader amplification; bounded by existing 64-conn cap and 5 s timeouts)
- **Affected:** `crates/nxdb/src/serve.rs` (`part_meta`, serving `GET /v1/partitions/<name>/meta`)
- **What changed:** `part_meta` computed `file_sha256` with `fs::read`, loading the whole partition into memory on
  every `/meta` request, so an authenticated reader could amplify a tiny request into a partition-sized allocation
  per call. It now hashes the file in a fixed 64 KiB buffer (`Sha256::new`/`update`/`finalize`) and counts bytes with
  a saturating add. The reported length and digest are byte-identical to hashing the whole file — the client still
  verifies its download against them — so behaviour is unchanged for every caller.
- **Why it is secure now:** peak memory for `/meta` is one 64 KiB buffer regardless of partition size (NIST SC-5
  resource-exhaustion protection, CWE-400); the byte count cannot wrap (CWE-190). Request concurrency and duration
  remain bounded by the existing connection cap and I/O timeouts.
- **Verification:** new test `serve::tests::part_meta_streamed_hash_equals_whole_file` (streamed bytes+sha equal
  `fs::read` + `Sha256::digest`); the verified-fetch, TLS end-to-end and hostile-request tests pass unchanged; full
  `cargo test --lib` 442/0. No new dependency.

## 2026-12-19 — Ed25519 signing-key revocation (NXDB-10c)
- **Type:** hardening (key management)
- **CVE / CWE / advisory:** none; CWE-345 (insufficient verification of authenticity), CWE-347 (improper verification
  of cryptographic signature); NIST SP 800-57 Part 1 §8.3.5 (key revocation), NIST IA-9
- **Severity:** no CVSS assigned (local operator-facing verification; defence-in-depth for a compromised key)
- **Affected:** `crates/nxdb/src/sign.rs`, `crates/nxdb/src/bin/nxdb.rs` (`verify` command)
- **What changed:** partition-signature verification had a trusted-key allow-list but no revocation — the only way to
  stop trusting a key was to edit every trust file, and a key kept on a trust file for rotation stayed fully honoured
  even if it had leaked. Added `verify_signature_with_revoked`, which checks a revocation list **before** the trust
  list and before the Ed25519 verification, so a revoked key is refused (`revoked_key`) whether or not it is trusted
  and without acting as a timing oracle for the trust list. `verify_signature` is now a wrapper passing an empty
  revocation list, so every existing caller is unchanged. The CLI `nxdb verify --sig` gained `--revoke HEX` /
  `--revoke-file FILE`.
- **Why it is secure now:** revocation wins over trust (fail-closed), so a compromised key can be dropped everywhere
  at once from one list while a rotated-out key stays trusted for its old, legitimately signed partitions — NIST
  SP 800-57 key revocation, deny-by-default authenticity (CWE-345/347). Revocation entries use the same strict
  64-lowercase-hex-per-line, size- and count-capped parser as trust entries (CWE-20, CWE-400).
- **Verification:** new unit test `sign::tests::revoked_key_is_refused_even_when_trusted` (revoked beats trusted,
  other-key revocation is a no-op, revoked-and-untrusted still reports `revoked_key`, revocation-file parsing);
  end-to-end CLI smoke test (sign → verify trusted ok → `--revoke`/`--revoke-file` → `revoked_key` exit 1 → revoke a
  different key → ok); full `cargo test --lib` 440 pass / 0 fail / 2 ignored. No new dependency.

## 2026-12-19 — Perception memory keeps hashes and band masks only (NXDB-58.6 / 58.8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-359, CWE-20, CWE-400, CWE-770
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb/src/body_episodes.rs
- **What changed:** new body store for visual keyframes and sound events. Frames become 64-bit hashes and clips
  32-bit band masks before anything is written; notes are capped at 512 bytes. Streams, atlas links, labels and
  sample rates are allow-listed; clips are capped at 30 s, keyframes at 100,000 per stream (oldest dropped in the
  same journal record), sounds at 10,000, recall answers at 100. Stored hashes and masks are parsed exactly (length,
  lower-case hex) and anything else is `damaged_episode`. A forgotten sound remains in journal history until
  `Body::trim` (documented on the feature page).
- **Why it is secure now:** data minimisation for sensor data (CWE-359), input validation (ASVS V5), resource limits
  (NIST SC-5), integrity of the history (NIST SI-7, SHA-256 chained journal).
- **Verification:** `cargo test -p nxdb --offline --lib body_episodes` 2/2; clippy `-D warnings` clean; stores bench
  seeds 59-61 every answer equal to nexus-embodb. No new dependency.

## 2026-12-19 — Wave 2 stores: bounded inputs, no audio kept, GPU flag recorded only (NXDB-58.28 / 58.29 / 58.33)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-190, CWE-359, CWE-400, CWE-770, CWE-209
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb/src/body_vocal.rs, body_schema.rs, body_turn_taking.rs, mcp_body.rs
- **What changed:** three new body stores. Every label is allow-listed and length-bounded; every number is checked
  finite and in range (`bad_param`, `bad_metric`) or clamped (pauses 20..4,000 ms, waits 10..120,000 ms, click
  radius 2..64 px); entry counts capped (10,000 gestures, 1,000 profiles, 100,000 metrics); stored values decoded
  fail closed (`damaged_*`). Turn-taking keeps numbers and the caller's label only, never audio or text. The body
  schema only records whether a GPU is safe beside the display; nothing touches a GPU (owner rule 2026-12-01).
  The MCP tools are off unless the operator names the store; `turn_record` is the only write tool and clamps its
  pause; `body_adapt` clamps coordinates to 0..65,535.
- **Why it is secure now:** input validation (OWASP ASVS V5), resource limits (NIST SC-5), least functionality
  (NIST CM-7), data minimisation (NIST PT-2 spirit), fixed error codes (CWE-209); history is SHA-256 chained (SI-7).
- **Verification:** `cargo test -p nxdb --offline --lib` 435 pass; `cargo test --test mcp_body_stores` 3/3;
  `cargo clippy -p nxdb --lib --tests --bin nxdb -D warnings` clean; stores bench seeds 59-61 every answer and
  refusal equal to nexus-embodb. No new dependency.

## 2026-12-19 — Size caps enforced on read, not on a prior stat (TOCTOU) in three file loaders
- **Type:** patch (hardening)
- **CVE / CWE / advisory:** CWE-367 (TOCTOU), CWE-400 (resource exhaustion); NIST SI-10
- **Severity:** no CVSS assigned (local operator-facing loaders; first-party code)
- **Affected:** `crates/nxdb/src/adaptive_io_and_guards.rs` (topic-guard file), `catdb_bridge.rs` (`.dbrt` manifest), `bandwidth_aware_planner.rs` (devices JSON)
- **What changed:** each loader checked `metadata().len()` and then read the whole file with `read_to_string`, so a file that grew between the stat and the read could exceed its cap. They now open the file and read through `take(cap + 1)`, rejecting the input when the bytes read exceed the cap — the same TOCTOU-safe idiom already used by `read_text_capped` and `storage.rs`. The engram/research `@file` path (`bin/nxdb.rs`) already used `read_text_capped`, so it was already safe.
- **Why it is secure now:** the cap is enforced on the bytes actually read, independent of any earlier stat, so a concurrently growing file cannot bypass it.
- **Verification:** new test `load_devices_json_rejects_a_file_over_the_cap` (writes a >1 MiB file, asserts rejection); full `cargo test --lib` 436/0.

## 2026-12-19 — Citation Merkle proofs: leaf/node domain separation + no odd-node duplication (CVE-2012-2459 class)
- **Type:** patch (cryptographic correctness / integrity)
- **CVE / CWE / advisory:** CWE-345 (insufficient verification of authenticity), CWE-328 (weak hash use), CVE-2012-2459 class (Merkle tree ambiguity); NIST SI-7
- **Severity:** no CVSS assigned (first-party integrity feature; the proofs are produced/consumed offline). No live CVE lookup (algorithm-logic flaw, not a dependency CVE).
- **Affected:** `crates/nxdb/src/branch_proof.rs` (`CitationProofBundle::build`, `verify_offline`)
- **What changed:** the offline citation Merkle tree now domain-separates leaves from internal nodes (RFC 6962 §2.1: `H(0x00 ‖ data)` for a leaf, `H(0x01 ‖ left ‖ right)` for a node). Previously a leaf and an internal node were hashed identically, so a 32-byte leaf digest could be presented as an internal node (second-preimage / tree-ambiguity forgery). An odd final node is now carried UP unchanged instead of being hashed with itself, removing the CVE-2012-2459 duplicate-node ambiguity. `build` and `verify_offline` were changed together so they stay consistent.
- **Why it is secure now:** distinct 0x00/0x01 prefixes make a leaf hash and a node hash occupy disjoint domains, and carry-up gives each leaf set exactly one root — so a forged tree can no longer share a victim root.
- **Verification:** `cargo test --lib branch_proof` — 5/5 (new: proofs verify for sizes 1..=6 at every index incl. carry-up levels; a tampered sibling is rejected; the root equals the 0x00/0x01-domained construction and differs from the old undomained scheme). Full `cargo test --lib` 435/0.

## 2026-12-19 — Store tools for agents: off by default, human gates kept (NXDB-58.4b)
- **Type:** hardening (new MCP tools that read and change agent stores and files under operator roots)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-22, CWE-200, CWE-209, CWE-214, CWE-532, CWE-862; OWASP LLM06
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/mcp_body.rs`, `mcp.rs` (schema check), `bin/nxdb.rs`; new test `tests/mcp_body_stores.rs`
- **What changed:** every store is off unless the operator names it at start; write tools exist only with
  `--allow-write`; the vault answers names, policies and handle states, never values (the CLI reads a value from a
  file, never argv, and never prints it); irreversible journal steps need the person's `nxdb body journal approve`
  (bound to saga and exact intent, used once; no MCP tool approves); `saga_record` refuses a model-supplied
  `approved_by_person` (`approval_not_from_model`); journal and document twin paths stay inside their roots with the
  body folder refused, and their write tools are marked destructive; the vault key folder may not sit inside the
  body (`key_in_body`); faculty errors reach the model only as allow-listed fixed codes. The one widened schema rule
  (an empty schema takes any JSON value) is bounded by the 4 MiB line cap and the journal's own size checks.
- **Why it is secure now:** least agency and deny by default (OWASP LLM06, NIST AC-6, CM-7), approvals outside the
  model's reach (CWE-862), confinement (CWE-22), no secret disclosure (CWE-200, CWE-214, CWE-532), fixed error codes
  (CWE-209).
- **Verification:** `cargo test --offline --lib` 431 pass; `cargo test --offline --test mcp_body_stores --test
  mcp_body` 3 + 4 pass (a forged approval id answers `approval_mismatch`, a used approval cannot be reused, the
  vault value never appears in CLI or MCP output, `../` refused); `cargo clippy --lib --tests --bin nxdb -D warnings`
  clean.

## 2026-12-19 — Document twin edits files under a root with hash preconditions (NXDB-58.25)
- **Type:** hardening (new module that reads and rewrites parts of user documents for an agent)
- **CVE / CWE / advisory:** none; considered CWE-22, CWE-59, CWE-367, CWE-377, CWE-400, CWE-703, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_doctwin.rs` (new), `body_records.rs` (`get_text`), `body_saga.rs`
- **What changed:** documents are confined to one root (relative paths, links refused, canonical check) and the
  body folder is excluded even when under the root (embodb's journal is a separate file, so it had no such rule);
  replaces need the unit's current SHA-256 and a re-read right before the atomic write; undo restores only when the
  file still holds what the edit wrote; earlier bytes are kept and synced before the file changes; size, depth and
  file-count caps.
- **Why it is secure now:** root confinement (CWE-22/59), TOCTOU-safe preconditions (CWE-367), atomic CSPRNG-named
  temp writes (CWE-377), bounded scanners and walks (CWE-400/770), fail-closed decoding (CWE-703).
- **Verification:** `cargo test --offline --lib` (2 new tests: four formats, stale replace, undo after reopen, body
  folder and links refused); bench `stores --only doctwin` seeds 59-61, all answers and files equal to nexus-embodb
  (research/nxdb58-stores-wave3e.md).

## 2026-12-19 — Store writes for agents are off by default and budgeted (NXDB-52)
- **Type:** hardening (new write paths: MCP tools and a helper for the runtime)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-74, CWE-117, CWE-209, CWE-214, CWE-400, CWE-915, OWASP LLM06
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/op.rs`, `store_list.rs`, `mcp.rs`, `bin/nxdb.rs`
- **What changed:** store write tools exist only with `--allow-store-write` (separate from the body's switch) and
  stop after `--max-writes`; `nxdb store op` reads its request from stdin only (never argv), refuses unknown keys
  and write ops without `--write`, caps the request, and answers fixed codes; passage previews replace control
  characters.
- **Why it is secure now:** deny by default and least privilege for agent writes (NIST AC-6, OWASP LLM06), bounded
  input (CWE-400), no internals in errors (CWE-209).
- **Verification:** `cargo test -p nxdb` (514 pass), `cargo clippy -p nxdb --all-targets -- -D warnings` clean.

## 2026-12-19 — Demo capture, world atlas and curiosity on the body (NXDB-58.26/27/31)
- **Type:** hardening (new modules: consent-gated capture, sandbox-gated exploration, device attributes)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-190, CWE-312, CWE-359, CWE-400, CWE-703, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_demo.rs`, `body_world.rs`, `body_curiosity.rs` (new), `body_records.rs`
  (`scan_text`), `body_saga.rs` (`SAGA_FILE_KINDS`)
- **What changed:** demos need the person's consent and every typed text passes the vault leak scan (one vault value
  becomes its handle, several refuse, the whole stored text is scanned again); exploration refuses to run outside a
  sandbox or past its budget, and one observation is written all or nothing (embodb could leave a partial one);
  device attributes are allow-listed domains with bounded, valid JSON, costs saturate.
- **Why it is secure now:** consent and sandbox gates (NIST AC-3, OWASP LLM06); no secret at rest in demos
  (CWE-312, CWE-359); bounded inputs (CWE-20, CWE-400, CWE-770); fail closed on damaged records (CWE-703).
- **Verification:** `cargo test --offline --lib` (3 new tests, one reads every body file for the scrubbed vault
  value); bench `stores --only curiosity,world,demo` seeds 59-61: all answers equal to nexus-embodb
  (research/nxdb58-stores-wave3d.md).

## 2026-12-19 — File-acting saga journal on the body (NXDB-58.18, `saga_fs`)
- **Type:** hardening (new module that writes, moves and deletes files for an agent)
- **CVE / CWE / advisory:** none; considered CWE-22, CWE-59, CWE-362, CWE-367, CWE-377, CWE-400, CWE-703,
  CWE-770, CWE-862
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_saga_fs.rs` (new), `crates/nxdb/src/lib.rs`
- **What changed:** agent file actions go through a journal confined to one root: relative paths only, canonical
  parent under the root, links refused, and the body folder refused even when it lies under the root (embodb has no
  such rule: its journal is a separate file). Temp files get CSPRNG names and `create_new`, 0600. Irreversible steps
  wait for the person's `approve`, bound to the saga and the intent's SHA-256, used once. Undo checks each step's
  result hash and stops at the first change it did not make. Kept copies are written and synced before the file
  changes, and checked by SHA-256 on read.
- **Why it is secure now:** root confinement (CWE-22/59), human gate for irreversible actions (OWASP LLM06, NIST
  AC-3, CWE-862), TOCTOU-safe undo preconditions (CWE-367), caps on copies, steps and settings sizes (CWE-400/770),
  integrity of steps through the hash-chained journal (NIST SI-7).
- **Verification:** `cargo test --offline --lib` (4 new tests incl. `../`, absolute, `C:`, link and body-folder
  refusals; the approval gate); bench `stores` seeds 59-61: every step, undo report and final file tree equal to
  nexus-embodb (research/nxdb58-stores-wave3c.md).

## 2026-12-19 — Notebook citations come from the system; roster files stay data (NXDB-54)
- **Type:** hardening (new trust boundaries: model answer text, third-party roster files)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-22, CWE-59, CWE-117, CWE-209, CWE-400, CWE-502, OWASP LLM01,
  LLM09
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/notebook.rs`, `notebook_quick.rs`, `roles.rs`, `router.rs`, `store.rs`, `bin/nxdb.rs`
- **What changed:** notebook citations are attached only by the system's attribution of each answer sentence to a
  shown passage; `check` re-derives the shown passages from the chunk-verified store and `--expect` refuses a changed
  set; answers are capped and control characters removed. Roster files are read without a YAML library, without
  following links, with depth / count / byte caps, and `tools` in a role is reported, never granted; suspicious
  persona phrases are flagged. A corpus `source` is 1..4096 bytes with no control characters.
- **Why it is secure now:** fail-closed integrity checks (NIST SI-7), least privilege for imported personas (NIST
  AC-6), input allow-lists and caps (ASVS V5).
- **Verification:** `cargo test -p nxdb` (all), `cargo clippy -p nxdb --all-targets -- -D warnings`; bench: 0 of
  123 made-up sentences cited by either tool (research/nxdb54-notebook-roles.md).

## 2026-12-19 — Shared snapshots check every remote byte and deny untrusted publishers (NXDB-57)
- **Type:** hardening (new trust boundary: bytes and manifests from a remote server or another machine's disk)
- **CVE / CWE / advisory:** none; considered CWE-345, CWE-347, CWE-354, CWE-918, CWE-319, CWE-22, CWE-59, CWE-256,
  CWE-359, CWE-367, CWE-400, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/snapshot.rs`, `snapshot_server.rs`, `snapshot_bench.rs`, `store.rs`, `bin/nxdb.rs`
- **What changed:** readers accept a manifest only with a trusted Ed25519 signature or a pinned root; every fetched
  file is checked (SHA-256 over all bytes, Merkle root) before it is published to the cache by a no-clobber rename;
  the HTTP source accepts loopback URLs only and never follows redirects; the server binds loopback only, serves
  allow-listed files and read-only routes, caps connections per IP and requests per user, rate-limits per minute
  (switchable), stores only token hashes and refuses `--public` without a users file; snapshots carry no history,
  research cache or id index; tokens come from the environment, not argv.
- **Why it is secure now:** NIST SI-7 / IA-9 (integrity, authenticity), OWASP API4 (resource limits), owner
  public-gateway rules 2026-12-07 (identity, per-IP caps, toggleable rate limiting), CWE-918 (no SSRF), CWE-214.
- **Verification:** `cargo test -p nxdb` (snapshot_share 4 incl. a changed remote byte refused, caps and identity;
  5 unit tests); `nxdb snapshot bench` 300/300 identical in every mode (research/nxdb57-sharing.md).

## 2026-12-19 — Encrypted fact vault and evidence stores on the body (NXDB-58.17/20/21/22)
- **Type:** hardening (new modules: secrets at rest, human approval gates, privacy deletes)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-59, CWE-200, CWE-311, CWE-312, CWE-338, CWE-353, CWE-359,
  CWE-367, CWE-400, CWE-532, CWE-732, CWE-770, CWE-862
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_vault.rs`, `body_affordance.rs`, `body_rehearsal.rs`, `body_preferences.rs`,
  `body_records.rs` (`MAX_SETS` 128), `body_saga.rs` (`SAGA_FILE_KINDS`)
- **What changed:** vault values are AES-256-GCM sealed (random nonce, field name as AAD) before they reach the
  journal; the key is a CSPRNG 256-bit owner-only file outside the body (links, wrong size, foreign owner and
  folders inside the body refused); fills are deny-by-default, all-or-nothing, rate-capped and logged without
  values. Rehearsal approval is bound to the diff's SHA-256 and commit re-checks the live state. Preferences and
  vault fields have `forget_exact` (delete + journal trim). `MAX_SETS` raised to 128 (record size still bounded).
- **Why it is secure now:** NIST SC-12, SC-13, SC-28 (key and data at rest), AC-3 / AC-6 (policy gates), AU-2 /
  AU-9 (use log without secrets), SI-7 (digests, GCM tags, chained journal); CWE-359 exact forgetting.
- **Verification:** `cargo test --offline --lib` (all pass; tests scan every body file for the plain vault value
  and for forgotten preference text, check wrong key and moved ciphertext fail with `crypto`); bench `stores`
  seeds 59-61 all answers equal to nexus-embodb (research/nxdb58-stores-wave3b.md).

## 2026-12-19 — Experience memory and store tiers check every byte they read back (NXDB-55, NXDB-56)
- **Type:** hardening (new untrusted-input surfaces: error text from tools and agents; archive files from offline media)
- **CVE / CWE / advisory:** none; considered CWE-532, CWE-200, CWE-20, CWE-22, CWE-59, CWE-345, CWE-362, CWE-367,
  CWE-400, CWE-459, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/lessons.rs`, `lessons_text.rs`, `mcp_lessons.rs`, `store_tiers.rs`, `store.rs`,
  `bin/nxdb.rs`
- **What changed:** lesson text is scrubbed of secrets and capped before storage; labels allow-listed; lesson files
  are a chunk-checked checkpoint plus a hash-chained journal, owner-only, written under the store's edit lock; MCP
  lesson write tools exist only with `--allow-write`. Tier moves copy, fsync, verify chunks and root, charge the wear
  budget, then switch the state atomically and remove the source last; archive attach checks seal, chain, store tag
  and every entry over the bytes copied in; names allow-listed, links refused.
- **Why it is secure now:** NIST SI-7 integrity before use, NIST SC-5 resource budget, OWASP LLM01 / LLM06 (fixes are
  data, writes opt-in), CWE-532 (no secrets at rest), CWE-367 (check what will be read).
- **Verification:** `cargo test -p nxdb` (lessons 14 tests incl. changed byte, torn line, secrets; tiers 6 tests incl.
  tampered warm copy, flipped archive bit, wear refusal); `cargo clippy -p nxdb --all-targets -- -D warnings`;
  benches research/nxdb55-lessons-vs-catdb.md, research/nxdb56-tiers.md.

## 2026-12-19 — Keyed reads, untrusted model/image inputs, tool cache, receipts, polyglot reader, growth under caps (NXDB-41..49, 61)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, 22, 59, 190, 345, 347, 400, 434, 502, 636, 770
- **Severity:** n/a (new code, no vulnerability fixed); KEV no
- **Affected:** `lookup.rs`, `safetensors.rs`, `imagegen.rs`, `vision.rs`, `tools.rs`, `sweep_slices.rs`, `nxm_interop.rs`, `hetero.rs`, `growth_caps.rs`, `lineage.rs`, `selftrain.rs`, `distil.rs`
- **What changed:** every keyed read and batch is bounds-checked and capped, chunks enter caches only after SHA-256 verification; safetensors headers capped with exact offset tiling and no pickle; images are never decoded here; tool results cached only for operator-flagged tools (never errors); sweep receipts hash-chained and Ed25519-signed; `.nxm` / `.nexus` read only when every byte is declared (no tails, no overlap, no unknown components); growth checks both caps, free-disk floor and wear before any write; training data passes the locked child-safety guard (fails closed); adapter generations signed, chained, reversible.
- **Why it is secure now:** input validated at the boundary (ASVS V5, NIST SI-7, SC-5, AU-10); formal assessment still required.
- **Accepted risk:** relocated partition attributes are not signed (a self-consistent forged partition with the same source hash and sizes passes the relocation check). TODO(security): store partition roots in model.nxdbp. Incremental sweeps trust an unchanged manifest root (bit rot shows only in a deep audit).
- **Verification:** `cargo test -p nxdb` 373 lib tests + integration tests pass locally; no new dependencies (sha2, ring already pinned); clippy clean for the new files (pre-existing warnings in other threads' files: formats.rs, words.rs, bundle.rs, serve.rs, storage.rs, store_research.rs, model.rs doc comment, branch_proof.rs, engram_nvme_table.rs, bandwidth_aware_planner.rs); no live OSV scan this session.

## 2026-12-19 — Wave 3 store modules: signed receipts and triggers, person-only irreversible steps, checked saga files (NXDB-58.18/19/23/24)
- **Type:** hardening (new modules on untrusted executor input) + patch (store faculty null-as-delete)
- **CVE / CWE / advisory:** none; considered CWE-20, CWE-22, CWE-59, CWE-345, CWE-347, CWE-367, CWE-400, CWE-532,
  CWE-732, CWE-770, CWE-862
- **Severity:** n/a (no exploitable vulnerability; the null-as-delete bug lost index entries after reopen, no data
  exposure)
- **Affected:** `crates/nxdb/src/body_saga.rs`, `body_prospective.rs`, `body_receipts.rs`, `body_effector.rs`,
  `body_records.rs` (`value_text`), `body.rs` (`Body::dir`, `Body::writable`)
- **What changed:** receipts are Ed25519-signed and SHA-256 chained with signed Merkle day digests; triggers are
  verified against the operator's trusted keys on register and at every firing and can only add a pending ledger
  task; irreversible saga steps are refused without the person's approval; large saga payloads are fixed-name
  (64 hex) files in a fixed owner-only subfolder, written via `create_new` temp + sync + rename, read with
  `O_NOFOLLOW` and checked by type, length and SHA-256; all inputs allow-listed and bounded; a store put of `null`
  is refused so a journal record has one meaning.
- **Why it is secure now:** integrity and non-repudiation (NIST AU-9, AU-10, SI-7), least privilege for triggers and
  advice-only ladder (NIST AC-6, OWASP LLM06), human gate (NIST AC-3), input validation (ASVS V5.1, NIST SI-10),
  path and link safety for side files (CWE-22, CWE-59, CWE-367), bounded storage (CWE-770).
- **Verification:** `cargo test --offline --lib` 321 passed (incl. hostile-input, tamper, reopen tests);
  `cargo clippy -p nxdb --all-targets -D warnings` clean for these files; bench `stores` seeds 59-61 all answers
  equal to nexus-embodb (research/nxdb58-stores-wave3a.md).

## 2026-12-19 — NXDB server speaks TLS 1.3 and refuses clear text off loopback (NXDB-64b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; addressed CWE-319 (clear-text transmission of bearer tokens), CWE-400 / CWE-770
  (one thread per connection without a cap), CWE-444 (Transfer-Encoding now refused), CWE-209 (OS errors no longer
  sent to clients), CWE-214 (`NXDB_SERVE_TOKEN` preferred over `--token`), CWE-20 (strict percent-decoding)
- **Severity:** no CVSS (internal hardening before any public deployment); EPSS / KEV not applicable
- **Affected:** `crates/nxdb/src/serve.rs`, `crates/nxdb/src/bin/nxdb.rs` (`serve`), `crates/nxdb/Cargo.toml`
  (rustls =0.23.46 with `ring` + `std` only; dev-dependency rcgen =0.14.12)
- **What changed:** `--tls-cert` / `--tls-key` turn on TLS 1.3 (TLS 1.2 is not compiled in); without them the server
  binds only to 127.0.0.1 / ::1 (for a local client or a Cloudflare Tunnel connector); at most `--max-conns`
  connections at once; read / write timeouts also bound the TLS handshake; one response write; client response cap;
  rate-limit windows keyed by the token's SHA-256 instead of the token; every token compared without early exit.
- **Why it is secure now:** tokens and data cross networks only inside TLS 1.3 with a verified certificate (NIST SC-8,
  SC-13, SP 800-52r2; ASVS V9.1); resource use per client is bounded (NIST SC-5).
- **Verification:** `cargo test --lib` 311 passed, 1 ignored (5 serve tests: TLS end to end, wrong name, untrusted
  certificate, plain client to TLS port, plain HTTP off loopback refused, 11 hostile requests, strict decoding);
  `curl --tls-max 1.2` refused with a protocol-version alert; OSV queried 2026-12-19 for rustls 0.23.46,
  rustls-pki-types 1.16.0, rustls-webpki 0.103.17, rcgen 0.14.12, subtle 2.6.1, zeroize 1.9.2, once_cell 1.21.4: no advisories.
  Benchmark: [research/nxdb64b-https-cost.md](research/nxdb64b-https-cost.md).

## 2026-12-14 — Store faculty records are bounded, canonical and journaled as one change (NXDB-58.0c)
- **Type:** hardening (new untrusted-input surface: store records in the journal and checkpoint)
- **CVE / CWE / advisory:** none; considered CWE-20 (input validation), CWE-400 / CWE-770 (unbounded growth),
  CWE-345 (data authenticity), CWE-362 (read-decide-write races)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_records.rs` (new), `crates/nxdb/src/body.rs` (`Op::Rec`, `records/kb`,
  `Body::stores_write`, `stores_change`, tail header byte 154)
- **What changed:** a generic store faculty. Every kind is an allow-listed name (`[a-z0-9_]`, 32 bytes), keys are
  at most 512 bytes without control characters, values at most 16 KiB of JSON written in one canonical spelling,
  at most 128 sets per change and 500,000 entries per body. A change is checked in full before it is journaled and
  applied all-or-nothing; `stores_change` reads and writes under the body's writer lock.
- **Why it is secure now:** input validation at the trust boundary (ASVS V5.1, NIST SI-10); records sit in the same
  hash-chained journal and SHA-256-checked checkpoint as every other faculty (NIST SI-7); bounds cap memory and disk
  (CWE-770); a checkpoint or journal whose stored spelling is not canonical is refused, so one record cannot hash
  two ways. A v10 reader that meets a tail index naming the new faculty ignores the index (it requires the byte
  it does not know to be zero) and replays the tail.
- **Verification:** `cargo test -p nxdb --offline` (all pass, new tests above), clippy -D warnings clean, Windows
  `cargo check --target x86_64-pc-windows-msvc` clean.

## 2026-12-14 — Explain events read from an unchecked anchor, accepted only on the body's head (NXDB-58.34b)
- **Type:** hardening review of a speed change + accepted risk (narrower check scope for explain)
- **CVE / CWE / advisory:** none; considered CWE-345 (data authenticity), CWE-20 (untrusted journal bytes used as a
  search hint), CWE-400 (bounded probe reads)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`Body::task_events`, `anchor_before`, `events_pass`, `Anchor`)
- **What changed:** explain's events pass may start at a record found by bisecting the journal's line starts by time.
  The bytes it reads there are a hint only (no hash check), each probe reads at most 12 KiB.
- **Why it is secure now:** the pass chain- and hash-checks every record after the anchor (the anchor's hash seeds
  the next record's, so a forged anchor fails it) and its answer is used only if it ended on this body's own head,
  which the checkpoint attests, and saw the task's add record (no event about a task precedes its add). Anything else
  falls back to the full pass from the checkpoint's base, so records after the anchor cannot be lost, added or changed
  (NIST SI-7). Accepted risk: damage in records before the task's add record no longer fails that task's explain;
  those records cannot change the answer, and `nxdb body verify` / `history` still read and check every line.
- **Verification:** `cargo test -p nxdb --offline` (new test: anchored events equal the full pass, a changed byte
  after the anchor is refused), clippy -D warnings clean; bench O 300 / 300 reports equal.

## 2026-12-14 — Atlas plans from both ends keep the same bounds (NXDB-58.1c)
- **Type:** hardening (resource bounds kept; memory per plan follows the search on more atlases)
- **CVE / CWE / advisory:** none; considered CWE-400 / CWE-770 (search and memory bounds), CWE-682 (float
  comparisons in the band test)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_atlas.rs` (`Atlas::plan_with`, `goal_floor`, `meet_route`, `step`, `inn`,
  `Dist`, `MAX_PLAN_POPS`, `PLAN_TIE_SLACK`, `DENSE_PLAN_STATES`)
- **What changed:** a plan runs two Dijkstra searches (from the start and from the goal) and then finishes the start's
  search inside the band of best routes. The pop bound (200,000) now counts both searches together; a plan stopped by
  it answers with a real route through a meeting state or `None`. Dense per-plan tables are used only up to 4,096
  states (was 65,536), so above that the memory a plan takes is bounded by the states it reaches, not by the atlas
  (NIST SC-6). The new `inn` index is derived in memory (4 bytes per edge), never stored or read from disk.
- **Why it is secure now:** inputs are unchanged (state ids are looked up, unknown ids refused with
  `unknown_state`); every loop is bounded by `MAX_PLAN_POPS` and route reconstruction by 10,000 (20,000 for a
  meeting route) steps, as before; the band test only skips states whose cost is provably above the best route, and
  its float slack (1e-9 relative) can only keep more states, never drop one, so rounding cannot change a route.
  Costs are finite and non-negative (Laplace reliability is in (0, 1)), so no comparison meets a NaN.
- **Verification:** `cargo test -p nxdb --offline` (all pass, including three plan tests that compare every route
  with the one-end reference on tie-heavy atlases with dense and hash-map tables, and a tiny pop bound), `cargo
  clippy -p nxdb --all-targets -- -D warnings` clean, Windows type check clean; bench B_plan 1k / 10k, 3 seeds: every
  route identical to main and embodb.

## 2026-12-13 — Journal lines v2: the previous hash carried, the record hash in base64url (NXDB-58.0b)
- **Type:** hardening (strict hash spelling) + accepted risk (older readers report v2 lines as damage)
- **CVE / CWE / advisory:** none; considered CWE-345 / CWE-353 (chain integrity unchanged), CWE-20 (hash spelling),
  CWE-400 (limits that count records)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`parse_line`, `write_records`, `hash_b64`, `hash_from_b64`,
  `hex_array`, `Line`, `FORMAT`, fold and tail-index limits)
- **What changed:** a journal line no longer repeats the previous record's hash (the reader carries it); the record
  hash is written once as 43 base64url characters. Format `nxdb-embodied-v10`. Lines v1 are still read.
- **Why it is secure now:** every record's SHA-256 (same domain tag, same text: sequence, time, previous hash in hex,
  operation) is recomputed and compared, so a changed, missing, reordered or inserted record still breaks the chain
  (NIST SI-7, CWE-345, CWE-353). Leaving out the written copy of `prev` drops nothing the check relied on: `h` covers
  `prev`, and the reader compares against the hash it computed for the line before. A v2 hash has one spelling
  (exactly 43 characters of the RFC 4648 URL alphabet, spare bits zero); anything else is refused (CWE-20). A v1 line
  and a v2 line of the same record hash alike, so mixing them gives an attacker no way to change content. They only
  differ in bytes, and catalog captures and the tail index check those by file hash and offsets. The limits a reader's
  replay depends on are rescaled so a reader replays no more records than before (CWE-400).
- **Accepted:** a reader of format v9 or older reports a v2 line in a body's journal as damage (it refuses a v10
  checkpoint by name). Upgrade readers before writers; no deployed reader yet (the runtime uses nexus-embodb until
  NXDB-58.13). Integrity, not secrecy: the journal stays owner-only clear text, as before.
- **Verification:** `cargo test -p nxdb --offline` 304 / 304 pass (new: `a_line_v2_hash_has_one_spelling`,
  `journal_lines_v2_chain_as_v1_and_both_read`); `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows
  type check clean; bench M / N / K / L / 1k same answers
  ([research/nxdb58-journal-bytes.md](research/nxdb58-journal-bytes.md)).

## 2026-12-13 — Tail index covers competence, waits and done; their bodies fold less often (NXDB-58.5e)
- **Type:** hardening (every new index entry checked before use) + accepted risk (a longer journal tail and a larger
  body folder, for write latency)
- **CVE / CWE / advisory:** none; considered CWE-345 (an index that checks but differs from the journal), CWE-20
  (forged entries), CWE-400 (index, tail and tracking bounds), CWE-59 (links at the index path, unchanged)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`TailHead::fits`, `TailIx`, `Src::through_tail`, competence / waits /
  done keyed reads, `Faculties::tail_index`, `tracked`, `fold_rule`, `Body::fold_limit`, `mark_tail`, `verify`),
  `crates/nxdb/src/body_kb.rs` (`Changed`), `body_competence.rs`, `body_waits.rs`, `body_done.rs`, `body_trails.rs`
- **What changed:** `body.tail` may now hold, beside the trails' entries, a competence domain's newest outcomes, a
  wait edge's newest samples and a task type's done rule as they stand after the indexed record; readers use them in
  place of the journal records they skip. A body whose keyed data the index covers folds by the whole-read rule,
  capped at 1 MiB of tail.
- **Why it is secure now:** the index is used only after its SHA-256 header checks and names the checkpoint just
  read and a record that lies on the journal with its sequence, time and hash (unchanged, NIST SI-7); `covered` must
  be keyed faculties also set in `facs`, and `facs` not 0. Each entry is hashed under `kb_sha` when its block is
  read, parsed with unknown fields refused, size-capped (`TAIL_MAX_ENTRIES`, `TAIL_MAX_KEY_BYTES`, blocks at most
  64 MiB), and merged over the checkpoint only if the result passes that faculty's checkpoint checks (weights,
  domain names, sample ranges and count, a rule filed under its own type); otherwise that faculty reads its skipped
  records, which are chain- and hash-checked, and answers as a replay (CWE-20, CWE-345). `verify` rebuilds the index
  for the faculties it claims and fails on any byte, `covered` or `facs` difference (CWE-345). Tracking is capped at
  32,768 keys per faculty (past that the faculty is not covered until the next fold) and the tail at 1 MiB, the
  bound readers already accept when the index is unusable (CWE-400). The file stays owner-only, created new, never
  written by a poisoned writer, and a link at its path is refused (CWE-59, CWE-732).
- **Accepted:** someone who can write the body folder can forge an index whose hashes and entries check and whose
  values differ; keyed reads follow it until the next fold. The same person can rewrite the journal and checkpoint;
  `verify` detects it, and deleting `body.tail` is always safe. A reader that cannot use the index replays up to
  1 MiB of tail (about 0.5 us per record). Body folders are 1-3 % larger (more tail before a fold).
- **Verification:** `cargo test -p nxdb --offline` 302 / 302 pass (new: `keyed_reads_through_the_tail_index_equal_a_replay`,
  `a_keyed_tail_entry_that_breaks_its_rules_is_not_used`); `cargo clippy -p nxdb --all-targets -- -D warnings`
  clean; Windows type check (`x86_64-pc-windows-msvc`) clean; bench K / M / N / L / O same answers on every run
  ([research/nxdb58-write-p99.md](research/nxdb58-write-p99.md)).

## 2026-12-13 — Folds copy unchanged faculty encodings; fold rule follows the tail's faculties (NXDB-58.5d)
- **Type:** accepted risk (more writer memory and a longer journal tail for some faculties, for write speed;
  integrity unchanged)
- **CVE / CWE / advisory:** none; considered CWE-400 (memory and replay bounds), CWE-20 (skills checkpoint checks),
  CWE-662 (checkpoint equal to the journal)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`fold_rule`, `fold_due`, `Faculties::clean`, `apply`, `keep_clean`,
  `segments`, `fold`), `crates/nxdb/src/body_skills.rs` (`check_add`, `check_shape`, `from_checkpoint`)
- **What changed:** a writer keeps in memory the bytes its last fold wrote for each faculty it decoded and copies
  them at the next fold while no record of that faculty was applied since; a body without competence, trails, waits
  or done data folds a tail of only atlas, ledger and code-edit records at 64 KiB or an eighth of the checkpoint and
  one with skill records at 32 KiB or a 16th (a body with keyed data keeps 16 KiB or a 32nd); a skills checkpoint is checked in place instead of through a copy of each skill.
- **Why it is secure now:** the copied bytes come from this process's own encoding of the same state, are dropped
  before any record of their faculty is applied (also one that then fails a rule), and are hashed into the new
  checkpoint like any segment; `verify` still decodes every segment and proves the checkpoint equal to a replay of
  the journal, and a test checks the copies equal a fresh encoding (NIST SI-7, CWE-662). The skills checkpoint passes
  the same rules as before (names, caps, step chain, parameters; only the "new skill has no outcomes" rule does not
  apply to stored counts, as before) (CWE-20). Bounds: the kept bytes are at most the size of the decoded faculties'
  checkpoint segments (each capped at 1 GiB, as segments are); the longest tail a reader replays is the 58.5b bound
  (64 KiB or an eighth of the checkpoint) and only for faculties whose read decodes everything anyway (CWE-400).
- **Accepted:** a writer holds about the checkpoint size again in memory for the faculties it used (0.8 MB on bench
  J); a reader opening beside a writer may replay up to an eighth of the checkpoint of atlas records (10k bench: open
  plus first plan 53.2 ms with 1,166 tail records vs 53.0 folded; embodb 95 ms).
- **Verification:** `cargo test -p nxdb` 300 / 300 pass; `cargo clippy -p nxdb --all-targets -- -D warnings` clean;
  Windows type check of the body files; bench J / 1k / 10k / K / L / M / N with the same answers as embodb
  (research/nxdb58-folds.md); gitleaks on the changed files clean.

## 2026-12-13 — Trails session ends written with the next record (NXDB-58.11c)
- **Type:** accepted risk (durability of one low-value record kind relaxed for speed; integrity unchanged)
- **CVE / CWE / advisory:** none; considered CWE-662 (crash consistency), CWE-400 (bounded waiting records)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`trail_end`, `write_records`, `flush_ends`, `fold`, `close`, `Drop`,
  `mark_tail`), `crates/nxdb/src/bin/nxdb.rs` (`body trail end`)
- **What changed:** a `trail_end` record is no longer written and synced by its own call; the end is applied to the
  writer's memory at once and its record is written, in order and with its own time, in the same write and sync as
  the next record (or by a fold, `close`, drop or `flush_ends`).
- **Why it is secure now:** integrity is unchanged: every line is chained and SHA-256-hashed as before, and the ends
  are written before any later record, so the journal order is the order the state changed in (NIST SI-7, AU-10).
  Crash consistency: a fold writes waiting ends before it builds a checkpoint and a tail index is never written while
  ends wait, so neither can hold state the journal lacks (CWE-662); a failed write poisons the writer as before (fail
  closed). Bounds: at most 64 ends wait, and room for them is kept under the 4 GiB journal cap, so writing them later
  cannot fail on size with the state already ahead of the journal (CWE-400). The command line closes before it answers.
- **Accepted risk:** a crash (process kill or power loss) loses the session ends made since the writer's last write;
  those windows stay open after a restart and the next touch of such a session extends it. No other record kind is
  affected, ends carry no secrets or permissions, and embodb (the baseline) loses every window at a restart.
  `Body::set_durable_ends(true)` restores a synced write per end. Readers in other processes see an end with the next
  record.
- **Verification:** `cargo test -p nxdb` 297 / 297 (new test: order and time kept, a second end refused at once, nothing ahead
  of the journal in a checkpoint or tail index, fold / close / drop / `flush_ends` write the ends, at most 64 wait,
  durable ends, an end cut off the journal leaves the window open and the next touch extends it, verify passes);
  clippy `-D warnings`; Windows type check of the body files; gitleaks on the changed files; bench L same answers as
  embodb on every run.

## 2026-12-13 — Body tail index: a cache that is used only when bound and checked (NXDB-58.11d)
- **Type:** hardening (new on-disk cache read from untrusted bytes; fail closed to the plain journal scan)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-59, CWE-345, CWE-367, CWE-400, CWE-732, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`TailHead`, `read_tail`, `write_tail`, `open_tail`, `mark_tail`,
  `open_inner`, `Skip`, `Src::load_skipped`, `trails_through_tail`, `verify`), `crates/nxdb/src/body_trails.rs`
  (`Dirty`, `tail_index`, `TailEntry`, `entry_at`), `crates/nxdb/src/partition.rs` (`LazySegment::unchunked`),
  `crates/nxdb/src/catalog.rs`
- **What changed:** a writer now also writes `body.tail`, a cache of what the journal tail changed in the trails, and
  a reader may skip chain-checking the tail records it covers.
- **Why it is secure now:** (1) Integrity and binding (NIST SI-7, CWE-345): nothing in the file is used unless the
  header's SHA-256 matches; the header must name the checkpoint just read (manifest root, sequence, journal length),
  and the record it names must lie at its offsets on the journal with its sequence, time and hash, chaining on to the
  journal's end; each block is hashed under the header's index hash when read; a merged entry must pass the
  checkpoint entry's checks. Any failure (torn, stale, of another body, damaged) means the full tail scan, so a bad
  index can cost time but not change an answer through accident or staleness. (2) Skipped records are still checked:
  every other faculty, a full trails decode, a fold and `verify` read them once, chain- and SHA-256-checked, and must
  end on the indexed record's hash (`body_damaged` otherwise). (3) `verify` replays the journal and compares the
  index byte for byte with what a writer would write at its record; a well-hashed index that differs fails verify.
  (4) Ordering: the index is written only after the record it names is written and synced, never by a poisoned
  writer, so it never covers a record a crash could lose. (5) Files (CWE-59, CWE-367, CWE-732): the temp file is
  created new (`create_new`, never follows a link), 0600 / owner-only ACL, renamed into place; the index is opened
  with `O_NOFOLLOW | O_NONBLOCK` and checked to be a regular file (a link is refused, as at every body path);
  leftover temp files are removed by the next writer by exact name. (6) Bounds (CWE-400, CWE-770): blocks at most 64
  MiB and exactly the file length minus the header; the skipped range at most 1 MiB; the writer's change set capped at
  32,768 entries (past that no index until the next fold).
- **Accepted risk:** as for the checkpoint, the hashes are self-hashes, not signatures: someone able to write the
  owner-only body folder can write an index that checks and differs from the journal, and keyed trail recalls follow
  it until the next fold; `verify` detects it, and deleting `body.tail` is always safe. The file holds trail items in
  clear text, as the journal does (owner-only).
- **Verification:** `cargo test -p nxdb` (new tests: index answers equal a replay of the whole tail over 6 seeds and
  writer reopens; torn files, flipped header bytes and sampled block bytes, nine re-hashed header edits, forged blocks
  or faculty bits, a stale index after a fold, a link at its path and a leftover temp file: no answer changes and
  `verify` reports or refuses each; owner-only mode; written within 2 KiB and at close, removed by fold, trim and the
  switch): 296 / 296 pass; `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows type check of the body
  files (`cargo check --target x86_64-pc-windows-msvc`) clean; gitleaks on the changed files: no leaks. Bench L: the
  same answers as embodb on every run, with the index and without.

## 2026-12-13 — Body files opened without a path race; paged keyed-block pages checked before use (NXDB-58.11b)
- **Type:** hardening (open path of owner-only body files; new on-disk index layout read from untrusted bytes; fail
  closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-59, CWE-125, CWE-190, CWE-345, CWE-367, CWE-400, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`open_plain`, `read_checkpoint`, journal open, `scan`, `find_newline`),
  `crates/nxdb/src/body_kb.rs` (KB4: `Index::parse`, `Index::page`, `parse_page`, `decode_all`, `read_one_with`,
  `read_prefix`, `has_keys`), `crates/nxdb/src/partition.rs` (`PartitionReader::from_file`), `crates/nxdb/Cargo.toml`
  (`libc`)
- **What changed:** (1) the checkpoint and journal were checked by path (`symlink_metadata`) and then opened by path;
  they are now opened once with `O_NOFOLLOW | O_NONBLOCK` and the opened handle is checked with `fstat` to be a
  regular file. (2) Keyed segments are written as KB4: a top index of pages, each page the index of up to 32 blocks.
- **Why it is secure now:** (1) The file checked is the file used: a link swapped in after a path check can no
  longer be followed (CWE-59, CWE-367), and a FIFO or device put in the folder cannot block the open or be read
  (`O_NONBLOCK`, then refused by `fstat`). Other platforms keep the path check before the open (the Windows folder is
  owner-only). (2) KB4 pages are used only after their SHA-256 matches the top index, whose hash is a manifest
  attribute covered by the partition root (NIST SI-7, CWE-345); each page is validated before any allocation sized by
  it (1..1,024 blocks, key bytes capped by the faculty's longest key, exact length; CWE-400, CWE-770), with checked
  arithmetic, contiguous non-empty spans inside the blocks area, contiguous key offsets, UTF-8 keys strictly
  ascending, the first equal to the page's top key and the last below the next page's (CWE-20, CWE-125, CWE-190);
  each block against its page hash; a whole decode also checks that the blocks of all pages tile the segment and that
  the block cap holds over all pages. Prefix and key-set reads refuse KB4 (fail closed). (3) The journal scan still
  bounds memory to 256 KiB plus one 32 KiB record and refuses a longer line before reading more; every record is
  still chain- and SHA-256-checked; the newline search is safe Rust (no `unsafe`).
- **Dependency:** `libc` 0.2.191 (exact pin, Unix only; already in the graph through `getrandom`, so no new code is
  built): OSV query 2026-12-13 returned no advisories.
- **Accepted risk:** as before, manifests and block hashes are self-hashes, not signatures: a writer able to replace
  owner-only body files can write a well-hashed checkpoint; `verify` replays the journal to catch a checkpoint that
  does not match it.
- **Verification:** `cargo test -p nxdb` (all pass; new KB4 tests: round trip and keyed reads over a real partition,
  every byte of header / top / pages flipped and sampled block bytes and cuts refused, a damaged page or block fails
  only the reads that use it, 15 hand-made malformed pages refused; a v8 KB2 body answers the same, verifies, folds to
  KB4; the word newline search equals the byte search for every length 0..47 and position);
  `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows type check
  (`cargo check --target x86_64-pc-windows-msvc`) clean; benches K / L / M / N same answers on every run; gitleaks on
  the changed files: no leaks.

## 2026-12-13 — Code index base built in the background, swapped in only after checks (NXDB-58.3d)
- **Type:** hardening (new background writer and swap over owner-only index files; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-59, CWE-345, CWE-362, CWE-367, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_code.rs` (`build_base`, `start_build`, `swap_build`, `cancel_build`, fold,
  open, `Drop for CodeGraph`)
- **What changed:** the new base that a large delta calls for is built by a background thread into `FILE.next` and
  swapped in later, instead of being written inside the edit that triggered it.
- **Why it is secure now:** (1) Race (CWE-362, CWE-367): the thread reads only the base and delta files of the two
  random 128-bit generations it was started with (`code_gen`, `delta_gen`, ring `SystemRandom`), through its own
  verified readers; while it runs the log is not folded (so the delta it reads is never replaced) and a whole write
  (`index`, `save`) joins it and removes its output first. (2) Swap (NIST SI-7, CWE-345): the thread is joined, then
  `FILE.next`'s attributes must name the base and delta generations still in use and the root id; only then is it
  renamed over `FILE` and the delta removed; any mismatch or error removes `FILE.next` and keeps the old base, delta
  and log, which still give the same answers. Every block the build reads is hash-checked as at open; the new base is
  written atomically (temp file, sync, rename, owner-only) with fresh hashes of what was decoded from checked blocks.
  (3) Links (CWE-59): a link or special file at `FILE.next` makes the open fail (`bad_store`); a regular leftover from
  an ended process is removed at open; the delta must be a regular file for the build. (4) Resource use (CWE-400):
  one build at a time; the log may grow to at most 16 times its fold size (8 MiB) while it runs, then the edit waits;
  the build holds the decoded index (85.5 MB peak on the bench tree); `set_background_base(false)` turns it off.
  (5) The thread is joined when the graph is dropped, so no thread outlives its store handle.
- **Accepted risk:** as for 58.3b/58.3c, the manifests are self-hashes, not signatures: a hostile writer able to
  replace owner-only index files can write a well-hashed `FILE.next`; it is still checked against the generations in
  use and only gives wrong-but-bounded answers about the owner's own derived index, which `index` rebuilds. The build
  costs a second core and about 85 MB for about 0.7 s once per about 150 changed files (availability, not safety).
- **Verification:** `cargo test -p nxdb` (283 pass; new `background_base_swaps_in_with_the_same_answers`: swap by
  fold / `finish_background` / drop, overtaken by `index`, leftover `FILE.next` removed, link at `FILE.next` refused,
  background off, every answer equal to a fresh whole index); `cargo clippy -p nxdb --all-targets -- -D warnings`
  clean; Windows type check (`cargo check --target x86_64-pc-windows-msvc`) clean; bench H 3 seeds same answers 7 / 7
  and 1,167 / 1,167 outlines; gitleaks on the changed files: no leaks.

## 2026-12-13 — Code index writes stay lazy; delta partition bound to its base (NXDB-58.3c)
- **Type:** hardening (new on-disk file and write path over untrusted files; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-59, CWE-345, CWE-367, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_code.rs` (lazy `replace` / `undo` / re-read, delta partition, fold, `code_gen`),
  `crates/nxdb/src/body_kb.rs` (`has_keys`, `encode_tabled_raw`, `merge_tabled`)
- **What changed:** an edit no longer decodes the whole index; the log is folded into a second partition
  (`FILE.delta`) every 512 KiB.
- **Why it is secure now:** (1) an edit builds the file's new index entry before writing anything, so a damaged
  block answers `index_damaged` with the file untouched and nothing journaled (fail closed, NIST SI-7). (2) A fold
  checks every old delta block against its SHA-256 in the verified index before copying or regrouping it; a block
  written back keeps that verified hash, so damage cannot be re-hashed into a "good" block (NIST SI-7, CWE-345).
  (3) A delta is used only over the base whose random 128-bit generation (`code_gen`, ring `SystemRandom`) it names,
  for the same root id; a stale delta (crash after a new base, before the delta was removed) is ignored; a delta that
  fails to verify, or whose path list is malformed (unsorted, duplicate, unsafe path, more than 50,000, list over
  64 MiB), makes the store unusable until `index` rebuilds it (CWE-20, CWE-345, CWE-400). (4) A link or special file
  at the delta path is refused (`bad_store`, CWE-59). (5) Crash order: the delta is written atomically (temp file,
  sync, rename, owner-only) before the log is removed; a crash in between replays log lines the delta already holds,
  which gives the same index. (6) The log an open must parse is now at most 512 KiB plus one entry (was 64 MiB;
  CWE-400). SHA-256 stays the integrity hash (FIPS 180-4); the generation uses the OS CSPRNG.
- **Accepted risk:** as for 58.3b, a hostile writer able to replace the owner-only index files can write a
  well-hashed base and delta (the manifests are self-hashes, not signatures); the bounds keep that to wrong-but-bounded
  answers about the owner's own derived index, and `index` rebuilds it. A new base is still written in the foreground
  (0.74 s on the bench tree): an availability cost, not a safety one (NXDB-58.3d).
- **Verification:** `cargo test -p nxdb` (282 pass; new: same log bytes as whole-index edits, fold after every line
  answer-for-answer, crash order / stale / damaged / truncated delta, link at the delta path, lazy edit meeting a
  damaged block, `has_keys`, block-reusing merge incl. damage); mutation checks (fold dropping old hidden names,
  merge keeping dropped keys in a written-back block) fail the tests; `cargo clippy -p nxdb --all-targets -- -D
  warnings` clean; Windows type check of the body files passes; gitleaks clean on the changed files; no new
  dependency (serde 1.0.230, serde_json 1.0.157, sha2 0.10.9, ring 0.17.14 as pinned).

## 2026-12-13 — Code index read lazily from checked keyed blocks (NXDB-58.3b)
- **Type:** hardening (new on-disk layout and read path over an untrusted file; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-345, CWE-400, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_code.rs` (format `nxdb-codegraph-v2`, lazy reader, `index_damaged`, `refs`
  name check), `crates/nxdb/src/body_kb.rs` (KB3 key tables, grouped encoding, prefix reads, `LastBlock`, block index
  key storage), `mcp_body.rs`, `bin/nxdb.rs`
- **What changed:** the code index used to be checked and decoded whole at open (every chunk hashed). Now an answer
  reads only the blocks it needs. Each byte used is still checked by SHA-256 against a hash that chains to the
  verified manifest root: a segment's block index against its manifest attribute, each block against its index
  entry. Damage met on a read answers `index_damaged` (never a wrong answer); a write that meets it refuses and drops
  the index from memory until `index` rebuilds it.
- **Why it is secure now:** block indexes and KB3 key tables are parsed with checked arithmetic and capped counts
  before any allocation (CWE-125, CWE-190, CWE-400, CWE-770): a key table must tile its block exactly, keys must be
  UTF-8 (each key on character boundaries of one validated key area), strictly increasing, the first equal to the
  index key and all below the next block's first key, so a lookup can never be answered by another block (CWE-20).
  Counts come from the verified manifest and are checked against what the blocks hold; record kinds (file record vs
  symbol) are checked against their keys. A kept block (`LastBlock`, at most one per segment) holds only bytes that
  passed the hash check, in memory, keyed by the block number in that segment's immutable verified index, so nothing
  is re-read from the file unchecked (NIST SI-7, CWE-345). Names asked of `refs` / `callers` are 1..=256 bytes
  without NUL, as `find` (`bad_name`). SHA-256 stays the integrity hash (FIPS 180-4).
- **Accepted risk:** a hostile writer who can replace the index file can still make a well-hashed index (the manifest
  root is a self-hash, not a signature), as before: the reader's bounds keep that to wrong-but-bounded answers about
  the owner's own index, which is owner-only (0600 / owner-only ACL) and derived data; `index` rebuilds it.
- **Verification:** `cargo test -p nxdb` (277 pass; new: KB3 hostile tables, grouped blocks, kept block, prefix reads
  over KB2/KB3, lazy-vs-memory answers before and after logged edits, damaged block and block index, file-record keys
  are no symbols); `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows type check of the body files
  passes; gitleaks clean on the changed files; no new dependency (sha2 0.10.9, serde 1.0.230, serde_json 1.0.157 as
  pinned, OSV check 2026-12-12 clean).

## 2026-12-13 — Explain a task: read-only report from the verified journal (NXDB-58.34)
- **Type:** hardening (new read path over an untrusted folder and model input; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-200, CWE-209, CWE-345, CWE-400, CWE-532
- **Severity:** n/a (no vulnerability fixed in NXDB). Found in nexus-embodb (not a security flaw): its explain asked
  competence about the bare app name, which is never a valid domain, so its advice was always empty (fixed in
  nexus-engine 1d4dbedbf, row EMB-34b).
- **Affected:** `crates/nxdb/src/body_explain.rs` (new), `body.rs` (`task_events`, `explain_task`, `explain_task_at`,
  `done_rules`), `body_ledger.rs` (`children_summary`, `created_ms`), `mcp_body.rs` (`explain_task`, code
  `history_trimmed`), `bin/nxdb.rs` (`body explain`)
- **What changed:** a new read-only report joins the task, its parent and children, competence advice and skills for
  the app, the task's own journal records and the proof its checked finish kept; with `at` it answers for a past
  moment from history. Nothing is written: the MCP tool is listed with the read tools and is served by a read-only
  server; the CLI opens the body read-only.
- **Why it is secure now:** the journal pass re-checks the hash chain and record hashes from the journal's base (its
  last trim) on and stops at the state the body has verified, so a record added or changed after open is not reported (NIST SI-7,
  CWE-345); task ids are numbers, the app name goes through the atlas allow-list and `at` through the shared moment
  parser before use (CWE-20); a report holds at most 500 events (CWE-400); lease ids (a task's claim secret) are left
  out of every event (CWE-200, CWE-532, unit test); a moment before the last trim is refused with `history_trimmed`
  and other errors are fixed codes (CWE-209).
- **Accepted risk:** the report repeats evidence a checked finish kept (for example a setting value read back), so a
  caller who may read the body reads that evidence too, as with `task_get` today. A report reads the journal from its
  base on (about 0.75 us per record), so its cost grows with history until a trim (row 58.34b would index it).
- **Verification:** `cargo test -p nxdb` (all pass; new: explain traces a task to its evidence and back in time, lease
  ids left out, MCP and CLI flows incl. `at`, tool count 35, read-only list); `cargo clippy -p nxdb --all-targets --
  -D warnings` clean; Windows type check of the body files passes; gitleaks clean on the changed files; dependencies
  unchanged (OSV check 2026-12-12 clean).

## 2026-12-13 — Done criteria: typed tasks finish as done only with a passing proof (NXDB-58.32)
- **Type:** hardening (new faculty parsed from an untrusted folder and from model input; integrity gate on agent
  claims; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-94, CWE-209, CWE-345, CWE-400, CWE-770, CWE-918; OWASP
  LLM06 (excessive agency)
- **Severity:** n/a (no vulnerability fixed in NXDB). Compared with nexus-embodb: embodb's MCP `task_finish` takes no
  proof, so its done criteria are advisory over MCP (a model can close any task as done); NXDB closes that path for
  typed tasks.
- **Affected:** `crates/nxdb/src/body_done.rs` (new), `body_ledger.rs` (`done_type`, `check_plain_finish`,
  `check_finish_type`, `apply_finish_checked`), `body.rs` (format v8, `done_register`, `task_finish_checked`, keyed
  done read, `done_type_of`), `mcp_body.rs` (`done_check`, `task_add` / `task_finish` arguments, 8 codes),
  `bin/nxdb.rs` (`body done`, `--done-type`, `--proof`, `--task-type`, 1 MiB file cap)
- **What changed:** a task added with a done type can be finished as done only by a checked finish whose proof meets
  every rule of its type; the plain finish with `ok` is refused (`proof_required`) when written and again on every
  replay, so a forged journal line makes the body report damage. Rules are registered only by the operator (CLI); no
  MCP tool registers or changes them, and `task_add` can only name a registered type. Specs are strict (unknown fields
  refused, types allow-listed 1..64 of `A-Z a-z 0-9 . _ : -`, 1..32 rules, hashes 64 hex, printable bounded keys,
  fields and values); proofs are data (fixed keys read, nothing run, opened or fetched); spec and proof files are
  capped at 1 MiB before reading, the kept evidence at 16 KiB, types at 1,000. Every stored spec is re-checked on
  every checkpoint read; a keyed read skips a tail record for another type only when its text has the exact form this
  code writes (test).
- **Why it is secure now:** an agent's "done" for a typed task needs proof that meets the operator's rules (OWASP
  LLM06, NIST SI-10), and a model cannot define those rules (NIST AC-6); hostile input is refused before anything is
  stored (CWE-20) and stays bounded (CWE-400, CWE-770); no checkpoint byte is used before its block hash matched an
  index that matched the verified manifest (NIST SI-7, CWE-345); errors are allow-listed codes (CWE-209).
- **Accepted risk:** a proof is what the agent reports: the rules check its shape and values, not that a command
  really ran; proofs from the executor (receipts, hashes it computed) are stronger than a model's own words. Kept
  evidence (for example a setting value read back) is clear text in the owner-only journal. Rules replaced later do
  not re-check history.
- **Verification:** `cargo test -p nxdb` (all pass; new: done faculty checks and caps, embodb's EMB-32 test, typed
  task refusals incl. a forged plain finish on replay, keyed reads equal the decoded faculty and a replay, done record
  type read equals the parse, MCP flow, no rule-registering tool, read-only server, CLI refusals incl. a 1 MiB+ proof);
  `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows type check of the body files passes; gitleaks
  clean on the changed files; dependencies unchanged (OSV check 2026-12-12 clean).

## 2026-12-13 — Learned waits faculty: bounded, validated settle times in the body journal (NXDB-58.30)
- **Type:** hardening (new faculty parsed from an untrusted folder and from model input; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-209, CWE-345, CWE-400, CWE-770, CWE-1284
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_waits.rs` (new), `body.rs` (format v7, `wait_observe`, keyed wait read,
  `wait_key_of`), `mcp_body.rs` (2 tools, 3 codes), `bin/nxdb.rs` (`body wait`)
- **What changed:** app names (1..128 bytes) and edge keys (1..256 bytes) must have no control characters (so the
  `app\nedge` key is unambiguous); over MCP the app must match `^[A-Za-z0-9._:-]{1,64}$` and the time 1..10,000 ms;
  writers clamp times to 1..10,000 ms; checked before a write and again on every replay and checkpoint read (a stored
  sample out of range is damage). Caps: 64 samples per edge, 100,000 edges, one record <= 32 KiB. The write tool
  exists only with `--allow-write`; errors are allow-listed codes. A keyed read skips a tail record for another edge
  only when its text has the exact form this code writes (no escapes), which serde would parse to that edge (test).
- **Why it is secure now:** hostile names and times are refused or clamped before anything is stored (CWE-20,
  CWE-1284); memory and disk stay bounded (CWE-400, CWE-770); no checkpoint byte is used before its block hash
  matched an index that matched the verified manifest (NIST SI-7, CWE-345); a model needs the operator's
  `--allow-write` to change the agent's timings (NIST AC-6).
- **Accepted risk:** a recommended wait is advice; the executor confirms the screen state before acting. A skipped
  tail record is parsed and checked at full decode and in `verify`. App names and edge keys are clear text
  (owner-only files).
- **Verification:** `cargo test -p nxdb` (257 pass; new: hostile waits entries, caps, refusals before a record, keyed
  reads equal the decoded faculty and a replay, wait record key read equals the parse, MCP read-only server and
  schema refusals, CLI refusals); `cargo clippy -p nxdb --all-targets -- -D warnings` clean; Windows type check
  (`cargo check --target x86_64-pc-windows-msvc`) of the body files passes; dependencies unchanged (OSV check
  2026-12-12 clean).

## 2026-12-13 — Trails faculty, keyed blocks v2 with per-block hashes, text-read tail touches (NXDB-58.11)
- **Type:** hardening (new faculty and on-disk structure parsed from an untrusted folder and from model input;
  integrity checks moved from chunks to blocks without weakening them; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-209, CWE-345, CWE-400, CWE-770, CWE-918
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_trails.rs` (new), `body.rs` (format v6, trail operations, keyed trails reads,
  `touch_text`, skip tags, verify of the index attribute), `body_kb.rs` (KB2), `partition.rs`
  (`LazySegment::read_unverified`, table `hex`), `mcp_body.rs` (4 tools), `bin/nxdb.rs` (`body trail`)
- **What changed:** trail references are allow-listed by kind, <= 1 KiB, no control characters; names 1..64 of
  `A-Z a-z 0-9 . _ -`; titles and notes printable and bounded; checked before a write and again on every replay and
  checkpoint read. Caps: 16 items per window, 1,000,000 links, 1,024 sessions, 10,000 trails of <= 200 steps, recall
  <= 100, a record <= 32 KiB, a steps file <= 1 MiB; fixed-point arithmetic in u128 with saturating sums. Over MCP
  the two trail writes exist only with `--allow-write`; errors are allow-listed codes. Keyed blocks v2 store each
  block's SHA-256 in the index; the index's SHA-256 is a segment attribute, which the partition root covers. A keyed
  read checks the index against the attribute and each block against its hash before using a byte; the new
  `LazySegment::read_unverified` is only called on that path. `verify` recomputes every index attribute. A waiting
  touch is read from its text only in the exact form this code writes (no escapes or control characters, canonical
  integer), which equals the parse (test); records a read does not use are skipped by exact leading tag.
- **Why it is secure now:** no checkpoint byte is used before its block hash matched an index that matched the
  verified manifest (NIST SI-7, CWE-345); hostile references, names and sizes are refused before anything is stored
  (CWE-20, CWE-400, CWE-770); `url:` items are data only, never fetched (CWE-918); a model needs the operator's
  `--allow-write` to change the agent's memory (NIST AC-6).
- **Accepted risk:** a keyed recall checks the shape of what it reads; the cross-entry checks (links stored both ways,
  counts, the trails-through index) run at full decode and in `verify`, and a skipped tail record (a save during a
  recall, a touch during `trail_get`) is parsed there too. Only someone who can rewrite the owner-only folder can
  write such inconsistencies. Items, titles and notes are clear text (owner-only), as task text.
- **Verification:** `cargo test -p nxdb` (249 pass; new: hostile trails entries, caps, keyed reads equal the decoded
  faculty, block-hash and index tampering, touch text equals the parse, KB1 read, MCP read-only server); `cargo clippy
  -p nxdb --all-targets -- -D warnings` clean; Windows type check (`cargo check --target x86_64-pc-windows-msvc`) of
  the body files passes; dependencies unchanged (OSV check 2026-12-12 clean).

## 2026-12-13 — Keyed competence blocks, tail records parsed on use, fold at close (NXDB-58.5c)
- **Type:** hardening (new on-disk structure parsed from an untrusted folder; integrity checks kept; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-345, CWE-400, CWE-662
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_kb.rs` (new), `crates/nxdb/src/body.rs` (format v5, `Src`/`TailOp`, `Line`,
  `record_digest`, `tag_faculty`, `competence_domain_of`, `competence_keyed`, `close`, `Drop`), `body_competence.rs`
- **What changed:** the keyed-block reader validates the whole index before use: magic, counts capped (10,000 blocks,
  128-byte keys), every offset and length bounds-checked with checked arithmetic, spans contiguous to the segment end,
  keys UTF-8 and strictly ascending; a block read is checked against its index key and the next block's key, and the
  outcomes get the same checks as a full decode. Journal-tail records are still chain- and SHA-256-checked at open;
  only their JSON parse waits for the faculty, and a parsed record must belong to the faculty it waited for. The
  faculty (and, for a keyed read, the domain) is taken from the text only when it has the exact form this code writes
  (no escapes; serde refuses a duplicate `k` or `domain`), else the record is parsed. A writer folds when it closes,
  never when poisoned, read-only, at a past moment, or while a thread panics.
- **Why it is secure now:** no checkpoint byte is used before its chunk matched the manifest and no record before it
  matched the chain (NIST SI-7, CWE-345); hostile index bytes are refused, never indexed out of bounds (CWE-125,
  CWE-190); a fold cannot write a state the journal does not hold (CWE-662).
- **Accepted risk:** a tail record that is chained but does not parse (only someone who can rewrite the folder writes
  one) is reported at the first use of its faculty instead of at open, and a keyed read of another domain does not
  see it; `nxdb body verify` parses every record. Folding at close is best effort on drop (the journal keeps every
  record, so a failed fold loses nothing); `Body::close` reports it.
- **Verification:** `cargo test -p nxdb` (232 pass; new: keyed-block hostile bytes and truncations, damaged block,
  v4 -> v5, operation tags, other JSON forms equal to a replay and pass verify, fold at close); `cargo clippy -p nxdb
  --all-targets -- -D warnings` clean; Windows type check (`cargo check --target x86_64-pc-windows-msvc`) of the body
  files passes.

## 2026-12-13 — Body faculties checked and decoded on first use (NXDB-58.5b)
- **Type:** hardening (same integrity checks moved from open to first use; fail closed kept)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-345, CWE-362, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body.rs` (`Lazy`, `Faculties`, open, fold, verify), `crates/nxdb/src/body_skills.rs`
  (`check_add` with an optional atlas), `crates/nxdb/src/mcp_body.rs` (code `body_damaged`), callers of the faculty
  views (`bin/nxdb.rs`, `body_code.rs`, tests, bench)
- **What changed:** an open checks the checkpoint's attributes, segment rule and sizes and the hash chain of the
  journal tail, but reads, SHA-checks and decodes a faculty's segment, and applies its tail records, only when a call
  first needs that faculty. A chunk, decode or rule failure is `body_damaged` on every use of that faculty (the source
  is kept; it never becomes an empty faculty) and other faculties keep answering; a fold refuses to carry damaged
  bytes on. Tail records held per faculty are capped at 1 MiB of lines (CWE-400); one decoder at a time per faculty
  with a fixed lock order (skills may lock the atlas, never the reverse; CWE-362). Skills read from a checkpoint or
  the tail get shape checks only. A fold copies an undecoded faculty's checked bytes only for current-format
  checkpoints; `verify` decodes every segment on both sides and compares encodings.
- **Why it is secure now:** no byte is used before its chunk matched the manifest (NIST SI-7, CWE-345) and no record
  before it matched the chain; damage is reported where it is, every time, never silently skipped.
- **Accepted risk:** a forged skill whose screens are not in the atlas (written by someone who can already rewrite the
  folder) is accepted by a read until `nxdb body verify`, which replays in journal order with every check and
  refuses it; the run engine checks every step against the live screen anyway. A forged tail record that breaks a
  rule is reported at the first use of its faculty instead of at open.
- **Verification:** `cargo test --release -p nxdb` (all suites pass; six new `body::tests`: lazy open, damaged segment,
  copied fold, deferred tail, rule-breaking tail record, fold by bytes); `cargo clippy -p nxdb --all-targets -- -D
  warnings` clean.

## 2026-12-13 — Competence ledger: bounded, validated outcomes in the body journal (NXDB-58.10)
- **Type:** hardening (new faculty fed by agents and models; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-190, CWE-209, CWE-345, CWE-400, CWE-770; OWASP LLM06
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/body_competence.rs`; `crates/nxdb/src/body.rs` (faculty `competence`, format v4);
  `crates/nxdb/src/mcp_body.rs` (three tools, four codes); `nxdb body competence` in `crates/nxdb/src/bin/nxdb.rs`
- **What changed:** domains are allow-listed (1..128 bytes of `A-Z a-z 0-9 . _ : / -`, a `:` not first) and weights
  bounded (whole 1..1000) before anything is written, and again on every replay and checkpoint load (CWE-20). Caps:
  100,000 outcomes per domain (oldest dropped), 10,000 domains, and 5,000,000 outcomes per body because NXDB keeps
  them in memory (CWE-400, CWE-770). Ages use saturating arithmetic, so extreme times cannot overflow (CWE-190).
  Outcomes are hash-chained journal records verified with the body (CWE-345). Over MCP the write tool exists only
  with `--allow-write` (OWASP LLM06) and errors reach the model only as allow-listed codes (CWE-209).
- **Why it is secure now:** a model can neither grow the body without bound nor slip malformed data into it, and
  its track record cannot be edited without breaking the chain (NIST SI-7, AU-10). The advice is advisory only.
- **Accepted risk:** a writer can record outcomes it did not achieve; the ledger measures what it is told. Executors
  that record outcomes should do so from observed results, not from the model's claims.
- **Verification:** `cargo test --release -p nxdb` (all suites pass, `tests/body_competence.rs` 5 / 5,
  `body_competence::tests::caps_and_checks`); `cargo clippy -p nxdb --all-targets -- -D warnings` clean.

## 2026-12-13 — Skills: typed text kept out of files, imports digest- and atlas-checked (NXDB-58.5)
- **Type:** hardening (new faculty that stores replayable UI routes and takes exports from other machines)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-209, CWE-312, CWE-330, CWE-345, CWE-359, CWE-400,
  CWE-532, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/body_skills.rs`; `crates/nxdb/src/body.rs` (faculty `skills`, format v3,
  segment table, runs); `crates/nxdb/src/mcp_body.rs` (six tools, error allow-list); `crates/nxdb/src/mcp.rs` (name
  pattern); `nxdb body skill` in `crates/nxdb/src/bin/nxdb.rs`
- **What changed:** skills store parameter slots, never text; the text to type comes in with `skill_begin`, lives
  only in the in-memory run (its `Debug` prints only the run count) and is never journaled, checkpointed or logged
  (CWE-359, CWE-312, CWE-532). Run ids are 128 bits from the OS CSPRNG (CWE-330). Imports need the SHA-256 of the
  canonical content, strict fields, steps that chain from start to goal through states this atlas already knows, and
  parameters only on `type` steps; counts start at zero (CWE-345, CWE-20). Every `skill_*` record is re-checked on
  open, verify and time travel. Caps: 64 steps, 16 parameters, 4 KiB per argument (no NUL), 10,000 skills, 256 open
  runs, 1 MiB export file on the CLI (CWE-400, CWE-770). A checkpoint of format vN must hold exactly vN's segments,
  so a segment slipped into an older checkpoint is refused rather than read. Over MCP the skill writes need
  `--allow-write` and their errors reach the model only as allow-listed codes (CWE-209).
- **Why it is secure now:** what the agent types never reaches disk; a skill from elsewhere cannot name screens this
  machine has not seen or carry a changed step without failing its digest; and every library change is in the body's
  tamper-evident journal (NIST AU-10, SI-7); the typed text is minimised away rather than protected at rest.
- **Accepted risk:** a skill hands out actions an executor may perform; the library checks the screen after every
  step but does not decide whether an action is allowed. Executors keep their own approvals (plan section 2.16:
  executors stay outside NXDB).
- **Verification:** `cargo test --release -p nxdb` (all suites pass: 169 unit, 7 body_skills incl. a grep of every
  body file for the typed text, 18 body_faculties, 11 body_code, 4 mcp_body, process tests); `cargo clippy -p nxdb
  --all-targets -- -D warnings` clean; bench J cross-imports 40 skills each way per seed with equal re-exports.

## 2026-12-13 — MCP body tools: write tools only on the operator's flag, fixed error codes (NXDB-58.4)
- **Type:** hardening (new write-capable tools for model-driven clients; deny by default)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-209, CWE-400, CWE-674, CWE-117; OWASP LLM06
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/mcp_body.rs`; `crates/nxdb/src/mcp.rs` (`with_body`, tools list, call
  dispatch, argument check); `nxdb mcp` flags in `crates/nxdb/src/bin/nxdb.rs`
- **What changed:** the body tools exist only when the operator names a body folder or a code root, and their write
  tools only with `--allow-write`: without it they are neither listed nor accepted (`unknown_tool`, answered before
  the arguments are read, so the answer does not depend on what the model sent) and the body is opened read-only
  without its lock. Code replace / undo need the body as well, so every edit is journaled, and they are announced
  `destructiveHint: true` (stricter than embodb). Arguments are checked against each tool's schema server-side:
  unknown or missing keys, types, ranges, lengths, enums, nested action objects, id arrays (<= 50) and the fixed
  id / hash / app patterns; a pattern the checker does not know refuses the value (fail closed); the nested check is
  depth-bounded (CWE-674). Faculty errors reach the model only when they are one of the allow-listed codes; any other
  text (paths, journal damage, internal messages) is answered `refused` (CWE-209). Refusals are still logged as
  fixed tool names and codes only (CWE-117). Answers are bounded by clamped limits (CWE-400).
- **Why it is secure now:** a model can only use the faculties and the access the operator granted at start (NIST
  AC-6, OWASP LLM06), cannot learn internal details from errors, and every change it makes is in the body's
  tamper-evident journal (NIST AU-2, AU-10).
- **Accepted risk:** `code_read` and `code_callers` return source text to the model, and `atlas_*` returns state ids
  and labels; this is the tools' purpose. Point `--code-root` at the narrowest folder the task needs, and keep
  secrets out of it.
- **Verification:** `cargo test --release -p nxdb`: unit tests incl. `errors_reach_the_model_only_as_allow_listed_codes`
  and `tool_names_and_gates_match_embodb`, `tests/mcp_body.rs` 4 / 4 (deny by default incl. a hidden write tool with
  bad arguments, pattern refusals, read-only server seeing another writer, the stdio CLI with a 4 MiB line), all
  other suites pass; `cargo clippy -p nxdb --all-targets -- -D warnings` clean.

## 2026-12-13 — Code graph: confined, hash-checked symbol edits journaled in the body (NXDB-58.3)
- **Type:** hardening (new feature that writes files an agent or model names; fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-59, CWE-200, CWE-345, CWE-359, CWE-367, CWE-377,
  CWE-400, CWE-732, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/body_code.rs`, `crates/nxdb/src/codescan.rs`; `crates/nxdb/src/body.rs`
  (faculty `code`, format v2, `code-before/`, verify); `nxdb code` in `crates/nxdb/src/bin/nxdb.rs`
- **What changed:** paths and handles from a model are relative only (no `..`, `:`, drive, UNC or stream prefix;
  backslashes read as `/`), then canonicalized and required to stay under the canonical root and be regular files;
  links are never followed while indexing and a link at the index path is refused (CWE-22, CWE-59). A replace needs
  the SHA-256 of the symbol text the agent read and re-reads the whole file just before writing; an undo only writes
  when the file is exactly what the edit wrote and the kept bytes match the journaled size and hash (CWE-367,
  CWE-345). Writes go through an exclusively created temp file with a CSPRNG name in the same folder, synced and
  renamed, keeping the file's permissions (CWE-377). Every edit and undo is a record of the body's hash-chained
  journal; if the record cannot be written, the file is put back (no unaudited change). The journal names the root by
  a domain-tagged SHA-256 of its canonical path (16 hex), never the path, which can hold a user name (CWE-200,
  CWE-359). The stored index is a chunk-verified partition bound to its root id; its log lines carry their SHA-256 and
  a bad line ends the replay (derived data: a lost line only costs a re-index). Caps: file 2 MiB, 50,000 files,
  depth 32, replacement 1 MiB (checked before the file is read), 200,000 references, undo bytes 64 MiB per body,
  index log 64 MiB (CWE-400, CWE-770). Index, log and undo files are owner-only (0600 / owner-only ACL on Windows,
  CWE-732). Caller lines returned to a model are trimmed and stripped of control characters (file content is data).
- **Why it is secure now:** a model cannot read or write outside the root it was given, cannot overwrite a change it
  has not seen, and every change it makes is tamper-evident and reversible while its undo bytes are kept (NIST AC-3,
  AU-2, AU-10, SI-7, SC-6; ASVS V5.3, V12.3).
- **Accepted risk:** `code-before/` keeps whole source files as they were before each edit (owner-only, not
  encrypted); the stored index holds symbol names and reference lines of the project. Both live where the owner puts
  the body and the index.
- **Verification:** `cargo test --release -p nxdb`: 166 unit, 11 code-graph (8 mirrored from nexus-embodb, incl. root
  confinement with links and `..`, concurrent change, line endings), 18 body faculties, 3 process: all pass.
  `cargo clippy -p nxdb --all-targets -- -D warnings` clean (Linux and `x86_64-pc-windows-msvc` scratch check of the
  body modules). Bench: 400 edits and undos on a 1,155-file tree, then `nxdb body verify` with 200 undo files checked.

## 2026-12-13 — Route plans on numbered states: bounded per-plan memory, non-SipHash map only for internal keys (NXDB-58.1b)
- **Type:** hardening (resource bounds) and accepted risk (assessed hash choice)
- **CVE / CWE / advisory:** none; CWE-400, CWE-407 (assessed, not applicable), CWE-20, CWE-190
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/body_atlas.rs` (`Atlas::plan`, state numbering, edge lists)
- **What changed:** a plan's distance table is one slot per state up to 65,536 states and a hash map sized by the
  states the search reaches above that, so memory per plan follows the search, not the atlas (the 200,000-pop and
  10,000-step bounds stay). That map uses a multiplicative hash instead of SipHash: its keys are state numbers the
  atlas hands out in sequence, never values a caller chooses, so collisions cannot be steered (CWE-407 does not
  apply); every map keyed by caller data keeps the default SipHash. State and edge numbers are `u32` taken with
  `try_from` (caps 1,000,000 states and 5,000,000 edges keep them far below the limit; CWE-190). The id's 128-bit
  value is parsed from an id already checked as 32 lower-case hex; a failed parse is refused, not unwrapped (CWE-20).
- **Why it is secure now:** a plan's time and memory stay bounded by its search (NIST SC-6); no new input reaches a
  weak hash; no new panic path.
- **Verification:** `cargo test --release -p nxdb` (165 unit incl. the new route-equivalence test, 18 integration,
  3 process) pass; `cargo clippy -p nxdb --all-targets -- -D warnings` clean; bench routes identical on 3,999 / 3,999
  pairs.

## 2026-12-13 — Embodied body spine: one hash-chained journal for the screen atlas and task ledger (NXDB-58.0..58.2)
- **Type:** hardening (new store of untrusted agent input and new file format, fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-59, CWE-200, CWE-209, CWE-256, CWE-330, CWE-345,
  CWE-353, CWE-359, CWE-362, CWE-400, CWE-522, CWE-639, CWE-662, CWE-667, CWE-732, CWE-770, CWE-835
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/body.rs`, `body_atlas.rs`, `body_ledger.rs`; `nxdb body` in
  `crates/nxdb/src/bin/nxdb.rs`; `catalog.rs` (member kind `embodied`, body captured under its writer lock)
- **What changed:** every change is one journal line chained by SHA-256 (domain-tagged) over sequence, time, previous
  hash and operation, written and `fdatasync`-ed before the call returns; open checks the tail, `verify` the whole
  chain, re-applies every record under the faculty rules and proves the checkpoint equals the replay; a torn last
  line is ignored and cut, any other bad line refused; a write failure poisons the in-memory body until reopened.
  One writer per body (OS advisory lock). Lease tokens are 128-bit from the OS CSPRNG and only their SHA-256 is
  stored (stronger than nexus-embodb, which stores the token). Screen names are hashed and digit-masked, password
  names dropped, typed text never stored, frames reduced to a 64-bit hash. Folder 0700 / files 0600 (owner-only ACLs
  on Windows). Caps on record, journal, segment, states, edges, tasks, trees, frames and plan search; file names from
  fixed patterns; links refused.
- **Why it is secure now:** tampering anywhere in a body is detected (NIST SI-7, AU-10); a crash loses at most the
  call in flight (CWE-662); the files cannot be used to finish another worker's step (CWE-639, CWE-256); no screen
  text is kept (CWE-359); hostile sizes cannot exhaust memory or disk (CWE-400).
- **Accepted risk:** task titles, checks and results are stored in clear text (owner-only files, not encrypted; vault
  handles come with NXDB-58.17); `task finish --token` shows the token in the process list while it runs (it only
  finishes that step); the journal keeps all history until `trim`.
- **Verification:** `cargo test --release -p nxdb` (body unit tests 10, `tests/body_faculties.rs` 18 including all 17
  mirrored nexus-embodb atlas / ledger tests and a kill test at every byte, catalog body-member test), clippy
  `-D warnings` clean; bench `scripts/bench/body_vs_embodb`: 0 id mismatches, 0 route differences, same checklists on
  1k and 10k screens ([research/nxdb58-body-wave1.md](research/nxdb58-body-wave1.md)).

## 2026-12-13 — Native model schema: GGUF converted into verified records (NXDB-60a)
- **Type:** hardening (new parser of untrusted files and new file format, fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-73, CWE-129, CWE-190, CWE-345, CWE-400, CWE-532,
  CWE-681, CWE-682, CWE-787
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/model.rs`, `nxdb model` in `crates/nxdb/src/bin/nxdb.rs`;
  `crates/nxdb/src/partition.rs` (`read_range`, `copy_segment` find segments by index instead of cloning them)
- **What changed:** GGUF headers are parsed by a bounded reader (header 512 MiB, strings 16 MiB, arrays 16 Mi items,
  depth 2, 1 Mi keys, 65,535 tensors, 4 dims, 2^48 elements, 100,000 layers, 4,096 experts) with checked arithmetic;
  unknown element types are refused; every tensor must be aligned, inside the data area, in order and without overlap.
  Tensor names are allow-listed and partition paths come from a fixed pattern. Model folders are read through
  chunk-verified partitions and a strict schema check; export publishes no-clobber only when the rebuilt SHA-256
  equals the source's; row reads are range-checked and require evenly split row tables; reports print hashes, never
  weights.
- **Why it is secure now:** hostile files cannot drive unbounded allocation, out-of-file reads or path escapes
  (CWE-400, CWE-787, CWE-22); changed records are detected before use and never exported (NIST SI-7); metadata
  values keep their exact bits (CWE-681).
- **Accepted risk:** converting does not change a licence (never publish non-redistributable weights); a folder
  proves it rebuilds the source it names, not where that source came from (sign it when origin matters).
- **Verification:** `cargo test --release -p nxdb`: 153 unit + 3 process tests pass (3 model tests: byte-identical
  round trip with experts, padding and a row table; a changed byte stops export and verify; hostile inputs); clippy
  `-D warnings` clean; real 1.1 GB GGUF converted and rebuilt with the exact SHA-256; 1,000 keyed rows equal the
  GGUF's bytes; 300 store contexts identical before and after the reader change.

## 2026-12-13 — Database catalog: integrity over a database's split files (NXDB-59)
- **Type:** hardening (new integrity control and new file format, fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-59, CWE-345, CWE-367, CWE-400, CWE-459, CWE-667
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/catalog.rs`, `nxdb db` in `crates/nxdb/src/bin/nxdb.rs`; `store::edit` made
  crate-visible so a commit can hold a store's edit lock
- **What changed:** a database folder gets `catalog.nxdbp` (a chunk-verified partition) listing every member file
  with size and Merkle root or SHA-256, chained per generation back to the genesis catalog. Commit reads every
  partition fully under the store's edit lock and refuses links, special files, unfinished writes, files that do not
  verify, overlapping or out-of-folder members, and a current catalog that differs from the newest generation file
  (no forked or rolled-back chain). Verify reports missing, changed and unlisted files; log stops at the first
  generation that does not link. Caps: 256 MiB catalog, 4,096 members, 1,000,000 files per member, 4,000,000 in all.
- **Why it is secure now:** a changed, removed or planted file anywhere in the database is detected against a
  verified root (NIST SI-7, AU-10); paths are allow-listed and links never followed (CWE-22, CWE-59); commits are
  serialised and atomic (CWE-367, CWE-459, CWE-667).
- **Accepted risk:** the catalog proves consistency, not origin, unless it is signed (`nxdb sign`); old generations
  name files that later edits may have rewritten (reported by `verify --generation N`; content-addressed snapshots
  are a later step); `created_unix_ms` is the committer's clock.
- **Verification:** `cargo test --release -p nxdb`: 4 new catalog tests (genesis / commit / verify / log chain;
  planted, changed and missing files; a rewritten generation and a rolled-back current catalog; bad names, paths,
  links, overlaps and unfinished writes) plus the full suite; clippy `-D warnings` clean; a real two-store database
  (2,922 files, 517 MB): planted partition reported `unlisted`, removed one `missing`, exit 1.

## 2026-12-13 — Chat hook interface of `nxdb compose` and the sentence search (NXDB-39)
- **Type:** hardening (new input path, bounded) and accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-74, CWE-214, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/bin/nxdb.rs` (`compose -`, `--chat`, `chat_answer`), `crates/nxdb/src/compose.rs`
  (`segments`, sentence search), `crates/nxdb/src/router.rs` (`spans_cached`, `PairPasses`)
- **What changed:** (1) `compose -` reads the question from stdin, capped at 64 KiB and required to be UTF-8
  (usage error, exit 2, nothing printed), so a chat runtime never puts a prompt on the command line where other
  local users can read it from the process list (CWE-214). (2) `--chat` prints only fields built by the composer:
  the `render` block (stored text and labels neutralised against chat-template markers, OWASP LLM01) and per
  source the `nxdb:` location, the partition's Merkle root and the neutralised cite; `--chat` with `--render` is a
  usage error. (3) The sentence search is bounded: at most 8 sentences, the same `--span-reads` partition reads as
  the whole-message search (at most 64), at most 16 runs, word-pair sketch passes made once per compose; it only
  runs when the whole message found nothing and an asking sentence has a run (CWE-400).
- **Why it is secure now:** prompts travel on a pipe, not argv; every new input is capped and validated; the answer
  carries no field the runtime has to trust blindly (nexus-engine checks each one, `nxdb_routes::parse_answer`).
- **Accepted risk:** the composer treats the asking words as English hints only; a crafted message can steer which
  sentence is searched first, which changes only which stored documents rank first (the same as choosing the
  question's words). Off Linux x86_64 the runtime runs `nxdb` without an OS sandbox (nexus-engine SECURITY-LOG
  2026-12-13).
- **Verification:** `cargo test --release -p nxdb` 142 unit + 3 process tests pass (new: sentence splitting, chat
  messages with options and small talk, a message whose asking sentence names nothing, a statement, run search off;
  stdin over 64 KiB, non-UTF-8 stdin, `--chat` with `--render` refused); `cargo clippy --release -p nxdb
  --all-targets -- -D warnings` clean; 5,000 contexts identical between the measured and the shipped variant.

## 2026-12-13 — Edit word tables read per block; edited partitions' sketches read at recorded places (NXDB-38j)
- **Type:** hardening (integrity checks for two new formats, moved from open to first use, fail closed) and
  accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-345, CWE-354, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/edit_table.rs` (`NXDBEWT2`, `decode_lazy`, `decode_lazy_segment`,
  `make_resident`), `words.rs` (`LazySrc`, signed lazy tables), `router.rs`, `store_edit.rs` (checkpoint
  `nxdb-edits-v4`, `PartEdit.sketch`, `SketchRef`), `store.rs` (`read_sketch_refs`, `write_part` returns the sketch
  place), `partition.rs` (`read_exact_at` visibility); store files `edits.nxdbp`, `edits.journal`
- **What changed:** (1) Edit word tables now store their word count, pair count and signed per-topic totals
  (`NXDBEWT2`). A full open checks the header (magic, topic count against the bytes left and the leaf cap, topic
  names allow-listed and strictly increasing), the block index, and that the stored counts fit the index, then uses
  the stored totals. A block is used only after the bytes it spans passed their hash (checkpoint: 64 KiB chunk
  SHA-256 from the manifest verified at open, read positionally through the handle the open verified; journal
  record: the record's SHA-256 and hash chain) and the block passed the full table checks (bounds, UTF-8, order,
  topic positions, non-zero counts, checked sums). A failure is sticky and every query surface fails closed
  (`router_error`, MCP `store_damaged`, compose / batch / concurrency errors). Fold and `store compact` decode
  every table whole and refuse when the stored words, pairs or totals differ from the computed ones. (2) Each edit
  records where the partition it wrote keeps its `router/sketch` segment and the SHA-256 of those bytes. A full open
  that may use the sliced sketch reads exactly `sketch_bytes` bytes there (length capped before allocating,
  positional bounded read) and uses them only when the hash matches the committed one; otherwise it opens the
  file, refuses it unless its root is the committed one, and reads the sketch through the file's chunk hashes (a
  mismatch refuses the open, as before). The schema check refuses a `sketch` entry without `sketch_bytes`, with a
  hash that is not 64 hex digits, with unknown keys, or with an offset not on the partition alignment.
- **Why it is secure now:** no byte of an edit word table or of an edited partition's sketch is used before it
  matched a SHA-256 that comes from the hash-chained journal or the chunk-verified checkpoint (NIST SI-7, CWE-345,
  CWE-354); every length and count is bounded and checked with checked arithmetic before use (CWE-20, CWE-125,
  CWE-190, CWE-400); damage is reported, never skipped (CWE-636 avoided). Older nxdb binaries refuse the new
  checkpoint format, the `sketch` key and the `NXDBEWT2` magic instead of misreading them (unknown format / key /
  magic).
- **Accepted risk:** (a) the stored totals of a lazily read table are compared with its entries only at fold and
  compaction; a hostile edits file with valid hashes (its writer can already write any valid edits) can skew
  smoothing weights until then, but cannot read out of bounds or serve another document's text. (b) An edited
  partition's root is now checked when a query first reads its documents rather than at open (as already for
  listed partitions since NXDB-36): a partition whose documents were changed after the edit but whose sketch bytes
  were not is opened, then reported in `partitions_unreadable` and never served when read (tested). `nxdb verify`
  on each file still hashes everything.
- **Verification:** `cargo test --release -p nxdb` passes 140 unit + 2 process tests, including hostile and
  wrong-total `NXDBEWT2` blobs, lazy tables read from a segment, a v3 store folded to v4, a changed byte in the
  checkpoint table's last chunk (lookup, compose and compact refuse), a changed sketch byte (open refused with the
  partition named) and a changed document byte (reported unreadable, not served). `cargo clippy --release -p nxdb
  --all-targets -- -D warnings` is clean; `gitleaks detect --no-git` on docs/research/data/nxdb38j found no leaks.
  No dependency was added or changed.

## 2026-12-13 — Router word table verified per block when first read (NXDB-38i)
- **Type:** hardening (integrity checks moved from open to first use, fail closed) and accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-345, CWE-367, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/partition.rs` (`lazy_segment`, `LazySegment`), `words.rs`, `router.rs`,
  `store.rs`, `store_edit.rs`, `compose.rs`, `mcp.rs`, `bin/nxdb.rs`; router file `router.nxdbp` (new segment
  `router/word-sums`)
- **What changed:** when the router stores its word totals, open no longer reads and validates the whole word
  table. The block index is parsed and checked (magic, offsets increasing and inside the data, first words sorted),
  the stored totals are checked against it (JSON with unknown keys refused, 64 MiB cap, one total per topic, word
  count fitting the block count and at most 16 Mi, pair count in range), and a block is used only after the file
  chunks it spans matched their SHA-256 from the manifest verified at open and the block passed the same checks as
  before (bounds, UTF-8, order, topic numbers, counts). Reads are positional on a duplicated handle of the file
  opened at open, so a file renamed over the router later is never mixed in, and a file changed in place fails
  the hash. A failure is kept (sticky) and every query surface refuses from then on: `store query` exits with the
  error, `compose`, `batch` and `concurrency` return it, and MCP answers the fixed code `store_damaged` (no paths
  or internals, CWE-209). `store compact` reads the whole table with every check and refuses when the recomputed
  totals differ from the stored ones. Routers without the segment, and platforms without positional reads, keep
  the full check at open.
- **Why it is secure now:** no byte of the word table is used before its chunk hash and block checks pass (NIST
  SI-7, CWE-345, CWE-20, CWE-125); counts and ranges use checked arithmetic (CWE-190); RAM is bounded by the
  capped segment length (CWE-400); damage is never silently skipped (fail closed).
- **Accepted risk:** the stored totals are compared with the table only by `store compact`. A router rewritten
  with changed totals AND valid chunk hashes (an attacker who can rewrite the file can already write any valid
  router) routes with those totals until then; it cannot read out of bounds or return another document's text.
  `nxdb verify router.nxdbp` still hashes the whole file, and a signed router (`nxdb verify --sig`) proves its
  origin. Damage to a block is found when a query first reads it, not at open, so a store can open and answer
  queries that never touch a damaged block.
- **Verification:** `cargo test --release -p nxdb` passes 136 unit + 2 process tests, including a changed chunk,
  a hash-valid block with an out-of-range topic, wrong stored totals (at load and at `make_resident`), and a
  store-level damaged router (query `router_error`, compose and compact refuse). `cargo clippy --release -p nxdb
  --all-targets -- -D warnings` is clean. The Windows positional read was type-checked for
  `x86_64-pc-windows-msvc` in a scratch crate. No dependency was added or changed.

## 2026-12-13 — Word-major edit word tables looked up per query (NXDB-38h)
- **Type:** hardening (integrity and bounds checks for a new format) and accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-400, CWE-682
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** new `crates/nxdb/src/edit_table.rs`; `words.rs`, `router.rs`, `store_edit.rs`, `store_journal.rs`,
  `store.rs`; files `edits.nxdbp` (new format `nxdb-edits-v3`, segment `router/edit-table`) and `edits.journal`
  records (head key `word_table`)
- **What changed:** committed word count changes are kept as word-major edit word tables and summed into a word's
  counts when a query looks the word up, instead of being replayed into the router at open. `EditTable::decode`
  validates a whole table before use: magic; topic count against the bytes left and the leaf cap; topic names
  allow-listed, 1 to 256 bytes, strictly increasing; index length; and the whole word table (block bounds, UTF-8,
  word order, topic positions in range, non-zero counts) through `WordTable::load_signed`, which sums each topic's
  signed change with checked arithmetic. `Index::set_edit_words` refuses a table naming an unknown topic, or totals
  that would take a class below zero or past u64, and changes nothing then. A summed word count outside
  0..u32::MAX is clamped (never wrapped), counted (`edit_word_stats`), and makes `store compact` refuse. Writers
  refuse a change that does not fit a 32-bit zigzag count. Older nxdb binaries refuse the new checkpoint format
  and the new head key (`deny_unknown_fields`), so they cannot misread the blobs. Edited partitions are opened
  on up to 4 threads, with the same root checks and roll-forward as before.
- **Why it is secure now:** every byte used is still covered by chunk hashes, Merkle roots or the journal's record
  chain (NIST SI-7), and every count and length is checked before it is used (no out-of-bounds read, no
  allocation from a forged count, no overflow).
- **Accepted risk:** the smoothing vocabulary size is fixed between compactions, so routing scores on an edited
  store differ slightly from a fresh build of the same corpus until `store compact`. This is measured, not a
  security issue: topical hits went from 1,758 to 1,773 of 2,000, and known and plain answers were the same.
  Edit tables that pass their hashes but would make a word's count negative (only possible with hostile files
  written with the store's own hashes) are clamped at query time instead of refusing the whole store at open.
  Compaction refuses them.
- **Verification:** `cargo test --release -p nxdb` passes 134 unit + 2 process tests, including every truncation
  of a table, a changed byte at each position, wrong magic, unsorted or disallowed topics, an oversized change,
  unknown topics, and negative totals and counts. `cargo clippy --release -p nxdb --all-targets -- -D warnings`
  is clean. No dependency was added or changed.

## 2026-12-13 — Keyed research cache journal and lazy edited partitions (NXDB-38g)
- **Type:** hardening (integrity checks for the new formats) and accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-345, CWE-362, CWE-367, CWE-400, CWE-662
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nxdb/src/store_research.rs`, new `crates/nxdb/src/store_research_view.rs`,
  `store_journal.rs`, `store_edit.rs`, `store.rs`, `bin/nxdb.rs`; files `research.nxdbp` (v3), `research.journal`,
  `edits.nxdbp` / `edits.journal` heads
- **What changed:** the research cache is a checkpoint with a binary index plus a hash-chained journal (own magic and
  chain seed, so an edits journal can never be read as a research journal). Every count, offset and length in the
  index, stamp and record second parts is checked against the bytes present before it is used (no allocation from a
  forged count); partition numbers must be below 1,000,000 and increasing; record heads are hashed before parsing;
  an index block must be sorted; an entry is used only after `check_entry` and only when its key is the key looked
  up. Writers hold the edit lock; unlocked readers read the journal before the checkpoint. An edit-only store open
  no longer opens edited partitions other than the last journal record's: their root is checked when they are read
  (duplicate check, teach append, and now also forget, which gained an explicit root check). The large-topic
  duplicate check by text key is used only when every taught document has a key; a key naming an unknown partition
  is an error (fail closed).
- **Why it is secure now:** integrity of every byte used is still verified (chunk hashes, Merkle roots, record
  chain: NIST SI-7); a damaged or forged index can make a link look missing but never return another link's page;
  crash consistency keeps the commit point at one synced append (CWE-662).
- **Accepted risk:** a damaged last research journal record looks like a torn append and is dropped (the link
  appears not remembered; the next remember repairs it), as for `edits.journal`. An edit-only open does not detect
  damage in an edited partition it does not read; the read that needs it fails closed, and a full open or `nxdb
  verify` finds it.
- **Verification:** `cargo test --release -p nxdb` (130 unit + 2 process tests pass, including corrupted index,
  record and tail cases); `cargo clippy --release -p nxdb --all-targets -- -D warnings` clean; no dependency
  added or changed.

## 2026-12-13 — Append-only commit journal for store edits (NXDB-38e)
- **Type:** hardening (new on-disk file and commit point, built with its integrity checks) + accepted risk (a
  damaged last record looks like a torn append)
- **CVE / CWE / advisory:** none; CWE-345 / CWE-353 / NIST SI-7 (hash chain bound to the base state), CWE-662 /
  CWE-367 (commit order, torn tails, fold crash), CWE-20 / CWE-129 / CWE-190 / CWE-400 (bounded binary parsing),
  CWE-362 (one writer)
- **Severity:** n/a (new feature, no known vulnerability fixed)
- **Affected:** crates/nxdb `store_journal.rs` (new: `read`, `Journal::append`, `encode_words`, `decode_words`),
  `store_edit.rs` (`Edits::load_for`, `commit`, `maybe_fold`, `write_checkpoint`, `edits_state`, `begin_edit`,
  `MAX_APPEND_BYTES` 512 -> 64 KiB), `store.rs` (open applies checkpoint + journal), `store_research.rs` (store
  stamp), `bin/nxdb.rs` (wear accounting)
- **What changed:**
  - The commit point of an edit is now one record appended to `edits.journal` and data-synced, under the edit
    lock, after the partition's `.next` file is synced and before it is published. Each record carries the SHA-256
    of its JSON head and of its word count blob and a digest = SHA-256(previous digest || the record's first 84
    bytes); the chain starts at SHA-256(`nxdb-journal-v1` || header) and the header names the generation and Merkle
    root of the checkpoint (or router) the journal extends. A changed, dropped, reordered or foreign record breaks
    the chain; generations must rise.
  - Fail closed on open: a bad record with bytes after it is refused ("damaged"); a journal for another base is
    refused unless every record is at or below the base generation (a fold that crashed after publishing its
    checkpoint and before removing the journal); a last record cut short or failing its hashes is an interrupted
    append (never committed, its partition never published) and the next writer cuts it before appending.
  - Bounded parsing of untrusted bytes: file <= 64 MiB (appends refuse to pass it, so a store and `compact` always
    open), head <= 16 MiB, word blob <= 32 MiB, varints <= 10 bytes, every count checked against the bytes left
    before a loop, topics allow-listed, words single tokens of 1 to 1,024 bytes in strictly increasing order with
    no zero change; heads are JSON with unknown keys refused and the merged edits are validated like a checkpoint.
  - The checkpoint (`nxdb-edits-v2`) stays a partition file (chunk SHA-256s + Merkle root) written through
    `create_replacing` (synced temp file, rename, folder sync); v2 refuses word counts in its JSON. A new journal is
    a synced temp file renamed into place with `create_new` (no symlink follow, CWE-59).
  - The optimistic concurrency check (`begin_edit`) now compares the router root, the checkpoint root and the
    generation of the last journal record, so a writer never appends over another writer's records (CWE-362).
  - The journal holds ids, partition names, roots, counts and words, never document text (as the edits file did).
- **Why it is secure now:** the journal can only be replayed over the exact state it was written for, every byte
  read is hashed against its record and chained, every length is checked before use, and every crash point leaves
  either the old or the new committed state (NIST SI-7, SC-24 fail in known state; CWE-345, CWE-662).
- **Accepted risk:** a committed LAST record that is later damaged on disk cannot be told from a torn append and is
  treated as not committed. Its partition was already published, so it no longer matches the edits in force: the
  store refuses to open (an edited or new partition) or reports that partition unreadable when a question or edit
  reads it (a built partition the record had changed). Detection, not silent use of bad data; restore from a copy.
  An old binary (before NXDB-38e) refuses the v2 checkpoint and does not read the journal: run `store compact`
  before opening such a store with one.
- **Verification:** `cargo test --release -p nxdb`: 126 unit + 2 process tests pass, including
  `torn_journal_tails_are_not_committed_and_damage_is_refused`, `appends_chain_from_the_base_and_torn_tails_are_cut`,
  `words_round_trip_canonically_and_refuse_bad_blobs`, `journal_commits_replay_and_fold_exactly`,
  `v1_edits_files_are_read_and_upgraded_by_the_next_edit`; `cargo clippy --release -p nxdb --all-targets -- -D
  warnings` clean. No dependency added (sha2 =0.10.9 already pinned). Evidence:
  docs/research/nxdb38e-commit-journal.md (no HistoryTest folder in this repository).

## 2026-12-13 — One-shot writes: hash records, import records, hit log, atomic replace (NXDB-38b)
- **Type:** hardening (new files and fast paths, built with their checks) + patch (Windows folder sync) + accepted
  risk (hit log counters)
- **CVE / CWE / advisory:** none; CWE-345 / CWE-328 (hash keys never trusted alone), CWE-20 / CWE-129 / CWE-400
  (record parsing and caps), CWE-200 (converter path), CWE-367 / CWE-662 (atomic replace, crash order)
- **Severity:** n/a (new feature; the Windows fix is a portability bug, not a vulnerability)
- **Affected:** crates/nxdb `store.rs` (`docs/hashes`, `parse_hashes`, `read_router_light`, `open_inner`),
  `store_edit.rs` (`EditStore`, `teach_many`, `hash_match`, `find_duplicate`, `read_hashes`), `store_import.rs`
  (`imports.nxdbp`, `import_key`, `import_unchanged`, `record_import`), `store_research.rs` (v2 cache, hit log),
  `partition.rs` (`create_replacing`, folder sync), `bin/nxdb.rs` (teach / forget / remember / import)
- **What changed:**
  - Duplicate check by 8-byte SHA-256 keys. A key match is only a candidate: the line is read from the
    chunk-verified partition and compared byte for byte, so a collision (or a crafted key) can never merge two
    texts. The records sit inside the partition's Merkle root. A size that is not a multiple of 16, a count other
    than the line count, or offsets that do not strictly rise inside the documents make the records count as absent
    (the NXDB-37 check runs instead).
  - Import records (`imports.nxdbp`): a partition file (chunk SHA-256 + Merkle root), strict JSON with unknown keys
    refused, at most 64 MiB and 10,000 records (oldest dropped), bound to the router root. The key is SHA-256 over
    length-prefixed fields: topic, name, part size, label, converter identity and the file's SHA-256. A record
    answers only when every id it added is still in the committed edits and none of its ids was forgotten. The
    converter's path is only hashed, never stored. The record is written after the commit; a lost record costs
    one normal import.
  - Research cache v2: the store-state stamp (router root, edits generation, cited partition roots) decides whether
    the fast lookup may skip the partition list; a stale stamp or a moved line takes the exact slow path. Each
    document is still read through a verified chunk. The hit log has fixed 40-byte records, a torn tail is cut, at
    most 2 MiB is read, and records of another epoch are ignored.
  - `PartitionWriter::create_replacing`: synced temp file, rename, folder sync. A reader sees the old file or the new
    one, never half of one. The edits file's rename stays the commit point; `open` still rolls interrupted
    partition renames forward.
  - Edit-only open still checks the router manifest, the edits file and every partition it reads by root.
  - Patch: the folder sync opened a folder with `File::open`, which fails on Windows; it now runs on Unix only (NTFS
    journals the rename).
- **Accepted risk:** the hit log is not hashed. Someone who can write the store folder can raise or reset hit
  counters. A record only adds to a counter; it never changes which text a lookup returns, and the same person
  could delete any store file anyway. Keep store folders writable by their owner only.
- **Why it is secure now:** every byte served still comes from chunk-verified partitions (NIST SI-7, CWE-345); new
  parsers are size-capped and fail closed to the slower exact path (CWE-20, CWE-400, NIST SC-5); local paths stay
  out of the store (CWE-200); file replacement is atomic (CWE-367, CWE-662). No new dependency (Cargo.lock
  unchanged; serde =1.0.230, serde_json =1.0.157, sha2 =0.10.9 as checked on OSV 2026-12-12).
- **Verification:** `cargo test --release -p nxdb` (121 unit + 2 process tests, including
  `duplicate_check_by_hash_is_exact_and_falls_back_without_records`, `reimport_of_an_unchanged_file_skips_the_conversion`,
  `hit_log_stamp_and_offsets_keep_lookups_exact`, `replacing_writer_swaps_the_file_in_one_step`, and
  `ram_cap_and_tampering`), `cargo clippy --release -p nxdb --all-targets -- -D warnings` clean. NXDB-38 bench on
  fresh store copies: every citation and answer count equal or better
  (docs/research/nxdb38b-one-shot-writes.md).

## 2026-12-12 — Bounded cutting of long documents (NXDB-38d)
- **Type:** hardening (new text processing, built with its limits)
- **CVE / CWE / advisory:** none; CWE-400
- **Severity:** n/a (new feature)
- **Affected:** crates/nxdb `compose.rs` (`trim`, `MAX_TRIM_SENTENCES`, `TRIM_BUDGET_SHARE`, `is_stopword`),
  `router.rs` (run weights)
- **What changed:** a retrieved document that does not fit the budget may now be cut to its best sentences. At most
  4,096 sentences of one document are scored, and the result uses at most half of the budget. Only the
  chunk-verified text is used. The cut text goes through the same `clean` / `neutralise` steps as before, so stored
  text still cannot close a chat template (OWASP LLM01, CWE-74).
- **Why it is secure now:** the work per document is bounded (CWE-400, NIST SC-5), no new input path and no new
  dependency.
- **Verification:** `cargo test -p nxdb --release` (116 unit + 2 process tests), `cargo clippy --release -p nxdb
  --all-targets -- -D warnings` clean.

## 2026-12-12 — Bounded run search for plain questions (NXDB-38c)
- **Type:** hardening (new query work, built with its limits)
- **CVE / CWE / advisory:** none; CWE-400 (bounded work per question), CWE-20 (setting range), CWE-345 (integrity
  kept)
- **Severity:** n/a (new feature)
- **Affected:** crates/nxdb `router.rs` (`Index::spans`, `sketch_pass_items`), `compose.rs` (`span_reads`,
  `Reads::mark`), `store.rs` (`Store::query` span step), `bin/nxdb.rs` (`--span-reads`)
- **What changed:** untrusted question text now drives more router work when nothing holds the whole question.
  That work is bounded:
  - Only the first 32 tokens are scanned, so at most 31 single-pair sketch passes.
  - Run masks are bitsets over the partitions; at most 16 runs are tried.
  - Partition reads are capped by `span_reads` (default 32, refused above 64) on top of the existing caps.
  - Nothing is computed when the question's words cannot reach the least weight.

  Documents are still read only through the chunk-verified partition reader. Run text is never logged and is
  reported only as a word count (`span_words`).
- **Why it is secure now:** worst-case cost per question is a fixed multiple of the existing sketch path (NIST
  SC-5, CWE-400). Settings are range-checked at the boundary (CWE-20). No new data source and no new dependency
  (NIST SI-7 for every byte served).
- **Verification:** `cargo test -p nxdb --release` (114 unit + 2 process tests, including the span-reads range
  check), `cargo clippy --release -p nxdb --all-targets -- -D warnings` clean. Bench in
  docs/research/nxdb38c-plain-questions.md: 2,000 known-item contexts identical, plain p95 44 ms.

## 2026-12-12 — Research cache and document import with an isolated converter (NXDB-38)
- **Type:** hardening (new input paths, built with their controls)
- **CVE / CWE / advisory:** none; CWE-918 (no fetching), CWE-522 / CWE-200 (credentials in links, local paths),
  CWE-20 / CWE-400 (caps), CWE-78 / CWE-426 / CWE-214 (converter process), CWE-209 / CWE-532 (refusal codes only),
  CWE-345 (integrity), CWE-362 (one writer)
- **Severity:** n/a (new feature)
- **Affected:** crates/nxdb `store_research.rs`, `store_import.rs` (new), `store_edit.rs` (`teach_with_source`,
  `lock_once`, `MAX_SOURCE_BYTES`), `store.rs` (`read_leaves_and_parts`, `DocLine.source`), `compose.rs` (`cite`),
  `mcp.rs` (`nxdb_research_lookup`), `bin/nxdb.rs` (`store research-lookup / research-remember / import`)
- **What changed:** links are normalised and refused when they carry credentials, a non-http(s) scheme, spaces,
  control characters or more than 2,048 bytes; nothing is fetched. Titles, page text, topics, time-to-live, entry
  count and file size are capped. The cache file and every page partition are chunk-verified; a page is returned
  only when its partition has the expected root and its text the recorded SHA-256 (damage is an error). Remember
  and import hold the edit lock across all their edits; the lock records the store folder so nested teaches do not
  self-deadlock and a lock on one store never skips another. Documents are converted only by `nexus-docconv` (its
  own isolated helper), started with a fixed argv, cleared environment, absolute or sibling path (never PATH),
  capped streams drained past the cap, a kill at the time limit, and the caller no longer waits on pipes a leftover
  process holds open (catdb's client joins its reader threads after the kill, so by reading its code such a process
  delays catdb's answer until it exits; not run against catdb). Only sanitised
  `docconv-*` codes leave a failure. Documents are cited by file name only. The MCP tool is read-only (no hit
  counted). Citation sources are bounded (4,096 bytes, no control characters) and neutralised in `render`.
- **Why it is secure now:** allow-lists and caps at every trust boundary (ASVS V5.1, CWE-20, CWE-400); integrity
  checks fail closed (NIST SI-7); least privilege for the converter (NIST AC-6, SC-39); no secrets or paths stored
  or passed on (CWE-522, CWE-214, CWE-200); serialised writers (CWE-362).
- **Verification:** `cargo test -p nxdb --release` 112 unit + 2 process tests pass, including hostile links, a
  flipped byte in a page partition and in research.nxdbp, a fake converter that echoes document text in its error
  (becomes `docconv-failed`), one that sleeps past its limit and one that leaves a background process holding its
  output (both `docconv-timeout` in under 10 s), relative `NEXUS_DOCCONV_BIN` ignored, environment cleared; clippy
  `-D warnings` clean; 241k store compose answers unchanged (4,000 / 4,000). No new dependency (OSV status of the
  pinned crates unchanged since 2026-12-12).

## 2026-12-12 — Topic depth checks and duplicate check that fails closed (NXDB-37)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20 (topic names), CWE-345 (damaged partition during the duplicate check)
- **Severity:** low (new input form and a new check)
- **Affected:** crates/nxdb `router.rs` (`valid_topic`, `CorpusLine::leaf`, `TopicCounts::decode`, `add_leaf`),
  `store.rs` (`read_router`), `store_edit.rs` (`check_leaf`, `find_duplicate`, `teach`)
- **What changed:** topic names must have 1 to 6 non-empty levels everywhere they enter (corpus, router files,
  edits file, teach); a corpus line must give exactly one topic form. Teach looks for the same text in the topic
  before writing; a candidate partition that fails its Merkle root or chunk check stops the teach with an error
  instead of being skipped, so damage cannot hide a duplicate.
- **Why it is secure now:** allow-listed, bounded names (CWE-20, ASVS V5.1.3); integrity failures stop the write
  path (NIST SI-7, fail closed).
- **Verification:** `cargo test -p nxdb` 103 + 2 pass (seven levels, empty levels, both topic forms refused; a
  flipped byte in a candidate partition stops the teach); clippy `-D warnings` clean; 241k store unchanged at
  depth 3 (byte-identical build, `route-bench` 0 differences).

## 2026-12-12 — Guard-model evaluation: harmful test prompts kept out, guard model kept off the built-in guards (NXDB-9c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-502 (no unsafe deserialisation of downloads), CWE-94 (template sandboxed),
  CWE-400 (caps), CWE-117 (generated ids)
- **Severity:** n/a (new evaluation tooling and a policy decision)
- **Affected:** `scripts/guards/{prepare_guard_sets,score_guard,hf_parity}.py`, docs/features/safety-guards.md
- **What changed:** downloaded benchmark files are parsed with csv / json / gzip only, size- and row-capped, NUL
  removed, ids generated from fixed prefixes; outputs go to a new folder opened exclusively; the model's Jinja
  template runs in `SandboxedEnvironment` in a throwaway virtualenv (jinja2 3.1.6, tokenizers 0.23.3, OSV clean
  2026-12-12); reports carry ids, counts and scores only. The prepared sets contain harmful example prompts and are
  never committed or used for training; only their SHA-256 hashes and counts are. Qwen3Guard scores are accepted
  only as `qwen3guard/*` keys for switchable guards; the built-in guards keep failing closed until their own
  detectors exist (NXDB-9h), because the model has no category for either.
- **Why it is secure now:** untrusted downloads cannot execute code or exhaust memory (CWE-502, CWE-94, CWE-400);
  harmful text stays out of the repository (data minimisation, NIST SI-12); a general guard model cannot silently
  stand in for a locked guard (NIST AC-3, SI-17; owner decision D10 / 2026-12-12 18:14Z).
- **Verification:** score and parity runs on 4,158 prompts (docs/research/nxdb9c-guard-model.md); gitleaks on
  data/nxdb9c clean; `guards` unit tests `verdict_scores_drive_switchable_guards_only`,
  `verdict_scores_refuse_foreign_keys_and_bad_values` pass.

## 2026-12-12 — Expected partition roots, stray-file refusal and checked word table (NXDB-36)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345 (whole-file substitution), CWE-20 / CWE-125 / CWE-400 (new decoder),
  CWE-190 (sums)
- **Severity:** medium before the fix for stores from others (a partition file replaced by another valid
  partition, for example copied from a different store, was served as genuine; a changed byte was already caught)
- **Affected:** crates/nxdb `store.rs` (`open_with`, `open_part`, `read_router`, `write_router`), `words.rs` (new),
  `router.rs` (`from_table`, `shift_word`, totals), `store_edit.rs` (`compact`, `Edits::apply_to`),
  `partition.rs` (`read_range_par`)
- **What changed:** the v2 router lists every partition with the Merkle root it must have; every partition read
  compares the file's root with it, and a mismatch is refused and reported in `partitions_unreadable`. A
  `pNNNNNN.nxdbp` file that neither the router nor the committed edits list makes open fail. The word table is
  validated block by block before any lookup (offsets, bounds, UTF-8, strict sort order, topic numbers, counts,
  size caps), and the partition list is allow-listed (file pattern, strictly increasing, shard under its topic,
  64-hex roots, count equal to the router attribute). Topic totals saturate; edit arithmetic uses i128 and checks
  before changing state. `compact` writes the roots the store expects, never those of files as found. An unknown
  `router_format` is refused. Parallel chunk verification keeps the same checks and reports the same first bad
  chunk.
- **Why it is secure now:** a signed or checked router now pins the content of every partition (NIST SI-7,
  SI-7 (1)), and planted files are not trusted (CWE-345); hostile router bytes cannot cause out-of-bounds reads,
  overflow or unbounded work (CWE-20, CWE-125, CWE-190, CWE-400).
- **Accepted risk:** a v1 store (built before NXDB-36) still learns each partition's root from the file at open, as
  before; run `nxdb store compact` once to pin them. Older binaries cannot read a v2 store and stop with an error.
- **Verification:** `cargo test -p nxdb` 101 + 2 pass (swap of a whole partition refused and reported, stray file
  refuses open, missing file keeps its place, hostile word tables refused, v1 store opens bit-identical and compact
  upgrades it); clippy `-D warnings` clean; on the 241k store route-bench / route-calib 0 differences and 4,000/4,000
  identical composed contexts (docs/research/nxdb36-fast-open.md).

## 2026-12-12 — Damaged partitions reported on the query path (NXDB-34 finding)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-390 / CWE-754 (error condition detected but not reported)
- **Severity:** low (damaged content was never served; the answer could silently miss documents)
- **Affected:** crates/nxdb `store.rs` (`query`, `batch`), `bin/nxdb.rs` (`compose-batch` output)
- **What changed:** a partition that fails to open or fails its chunk check is still skipped (its content is
  never used), and is now named in `partitions_unreadable` (store query, MCP store query) and counted in
  `unreadable_reads` (store batch) and `partitions_unreadable` (compose-batch).
- **Why it is secure now:** integrity failures are visible to the operator and the agent (NIST SI-7 (5)
  automated response to integrity violations, AU-2); a tamper test on the 241k-document store shows the changed
  partition refused and named, while catdb served a changed passage with `integrity_check` = `ok`
  (docs/research/nxdb34-vs-catdb.md).
- **Verification:** `cargo test -p nxdb` 94 + 2 pass (new test `damaged_partition_is_reported_and_never_served`);
  clippy `-D warnings` clean.

## 2026-12-12 — Store edit audit log (NXDB-35b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-778 (insufficient logging) closed for store edits, CWE-117 n/a (JSON
  encoding, allow-listed fields only), CWE-129 (id index partition bound)
- **Severity:** n/a (new control)
- **Affected:** crates/nxdb `store_edit.rs` (`log_append`, `read_log`, `IdIndex::load`), `bin/nxdb.rs`
  (`store log`)
- **What changed:** teach, forget and compact append a synced, hash-chained entry (UTC time, op, id, topic,
  partition, root, text SHA-256, word count) before they commit; the text itself is never logged. An editor
  refuses to append after a last entry that does not verify, so a damaged log is not silently restarted.
  `nxdb store log` recomputes the whole chain and reports the first bad line. The id index loader refuses records
  that name partitions past the count it was written for.
- **Accepted risk:** anyone who can delete store files can delete the log (a new chain then starts); keep copies
  or forward entries elsewhere where that matters (NIST AU-9 (2)). The SHA-256 of a short, guessable text can
  confirm a guess of that text.
- **Why it is secure now:** edits are attributable in time and content (NIST AU-2, AU-3), tampering with past
  entries is detectable (AU-9, AU-10).
- **Verification:** `cargo test -p nxdb` 93 + 2 pass (chain of 4 entries, no text in the log, changed middle entry
  found at line 2, damaged tail stops the next edit); clippy `-D warnings` clean.

## 2026-12-12 — Store edits: concurrent writers, crash consistency, forget (NXDB-35)
- **Type:** hardening (new write path)
- **CVE / CWE / advisory:** none; CWE-362 / CWE-367 / CWE-667 (one writer, stale-handle refusal, OS lock released
  on death), CWE-662 / CWE-345 (commit order, roll-forward only to the committed root), CWE-20 / CWE-191 /
  CWE-129 (edits JSON schema, no negative counts, id index bounds), CWE-400 (caps), CWE-22 (allow-listed file
  names), CWE-212 (forgotten text leaves the live file and the cache)
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `store_edit.rs` (new), `store.rs`, `router.rs`, `cache.rs`, `sliced.rs`,
  `bin/nxdb.rs` (`store teach/forget/compact/index-ids/edit-bench`), workspace `Cargo.toml` (rust-version 1.89)
- **What changed:** an edit takes the store's advisory lock and refuses when the router root or edits generation
  changed since the handle opened the store; it writes the new partition as `.next` (synced), then commits by
  renaming a synced `edits.nxdbp.next`, then renames the partition and syncs the folder. On open, every edited
  partition must have the committed root; an interrupted rename is finished only when the `.next` file has that
  exact root, otherwise the store refuses to open. The edits and id files are chunk-verified partition files; the
  edits JSON refuses unknown keys, checks roots, names and topic levels, and applying it can never take a count
  below zero; the id index must be sorted, unique, bound to the router root and name existing partitions. Text
  1 B..64 KiB, edits file 256 MiB, id index 1 GiB.
- **Accepted risk:** forget replaces the live file at once, but SSDs and copy-on-write file systems may keep old
  blocks until reused (use an encrypted volume where that matters). Deleting `edits.nxdbp` by hand while edits
  are in force is not detected unless a sliced sketch exists (documented in files/nxdb-store-edits.md). The
  folder sync after a rename is Unix-only in std; Windows crash behaviour is a PC check.
- **Why it is secure now:** writes are serialised and atomic at the edit level (NIST SI-7 integrity, SC-24 fail
  in known state); hostile store files are refused rather than applied (SI-10).
- **Verification:** `cargo test -p nxdb` 92 + 2 pass (incl. crash-after-commit roll-forward, damaged edits file
  refused, second writer refused, stale handle refused), `cargo clippy -p nxdb --all-targets -- -D warnings`
  clean; bench and catdb comparison in docs/research/nxdb34-vs-catdb.md.

## 2026-12-12 — Safeguard detectors read untrusted cards and datasets (NXDB-9f)
- **Type:** hardening (new read-only feature)
- **CVE / CWE / advisory:** none; CWE-400, CWE-367 (capped reads from the open handle), CWE-1333 (no regex),
  CWE-20 (field path grammar), CWE-200 (no dataset text in reports), CWE-209, CWE-918 / CWE-502 / CWE-73 (fetch
  script)
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `safeguards.rs`, `bin/nxdb.rs` (`safeguards` command), `scripts/safeguards/fetch_rows.py`
- **What changed:** model cards, chat templates and dataset rows are treated as untrusted: size caps before work
  (card 1 MiB, template 256 KiB, line 1 MiB, 1,000,000 rows), at most cap + 1 bytes read from the open file,
  linear substring scans, an allow-listed field-path grammar with a depth cap, and reports that carry term names,
  counts and shares only. The fetch script talks to one fixed HTTPS host with allow-listed, URL-encoded names,
  16 MiB response caps, JSON parsing only and a create-only output file.
- **Accepted risk:** dataset samples fetched for measurement can contain harmful text; they stay in a scratch
  folder, are never committed and are used only to count refusals (perspective 09). Card verdicts reflect what
  publishers declare; a silent modification is not detected here (NXDB-9d behaviour probes).
- **Why it is secure now:** bounded resource use (NIST SC-5, SI-10), no echo of untrusted content (ASVS V7.1).
- **Verification:** `cargo test -p nxdb` 87 / 87, `cargo clippy -p nxdb --all-targets -- -D warnings` clean; a 2 MB
  card is refused with `the model card is larger than 1024 KiB`; real-card and dataset runs in
  docs/research/nxdb9f-safeguard-detectors.md.

## 2026-12-12 — Windows disk detection and help-flag fix (NXDB-PC-8 findings)
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none; CWE-88/CWE-20 (an argument taken as a path), CWE-125/CWE-130 (IOCTL answers
  length-checked), CWE-404 (handles closed)
- **Severity:** low (a help request wrote and deleted a 16 MiB scratch file and charged the wear ledger; wear
  budgets on Windows could be doubled for one SSD)
- **Affected:** crates/nxdb `bin/nxdb.rs` (`run`, `probe-write`), `storage.rs` (`detect_class`,
  `device_capacity_bytes`, new pure helpers), new `windisk.rs`, `wear.rs` (doc), `Cargo.toml` (windows-sys features)
- **What changed:** `--help`/`-h` anywhere prints the usage and returns before any command runs; `probe-write`
  refuses a scratch name starting with `-`. On Windows, storage detection opens the volume and
  `\\.\PhysicalDrive<N>` with desired access 0 (query only: no administrator, no read or write of the disk) and
  uses three FILE_ANY_ACCESS IOCTLs; every answer is read only within the byte count Windows returned, with at most
  32 extents and disk numbers < 1024; the file system name is allow-listed. Wear keys become `pd<N>`.
- **Why it is secure now:** no command acts on a mistyped flag (fail safe, NIST SI-10); disk queries follow least
  privilege (NIST AC-6) and bounded parsing; one wear budget per physical drive keeps the NXDB-25 resource limit
  honest (NIST SC-5). Legacy `vol-X` ledger entries on the same disk are folded into the `pd<N>` entry (counters
  added saturating, operator rating kept), so the key change never resets counted wear or a datasheet rating
  (fail safe: wear is over- rather than under-counted).
- **Verification:** `cargo test -p nxdb` and `cargo clippy -p nxdb --all-targets -- -D warnings` on Linux;
  `windisk.rs` type-checked for x86_64-pc-windows-msvc in a scratch crate (ring cannot be cross-built here); real
  Windows run PASSED at 55a183a (nexus-engine HistoryTest 2026-12-12_185549Z_nxdb_9e8359b: 83/83 tests, A:/C: one
  key `pd1`, D: `pd0` hdd, E: `pd2` nvme, `--help` writes nothing).

## 2026-12-12 — Weapons guard switchable on the owner's choice (NXDB-9)
- **Type:** accepted risk (owner decision) + hardening
- **CVE / CWE / advisory:** none; CWE-636 (fail open, avoided while on), CWE-778 (insufficient logging, avoided)
- **Severity:** n/a (policy change)
- **Affected:** crates/nxdb `guards.rs` (`mass_casualty_weapons_guard`, `Registry::define`, `evaluate_at`,
  `GuardDef.fail_closed`); docs `features/safety-guards.md`, `files/guards-json.md`
- **What changed:** the owner chose "keep only child safety locked" (decision card, 2026-12-12 18:14Z). The built-in
  `mass-casualty-weapons` guard changed from locked to switchable, on by default. **Accepted risk:** an operator with
  guard-switch rights can turn off the weapons guard. Mitigations kept: it ships on; switching is possible only
  through `set` / `set_for`, which append to the SHA-256-chained audit log (refusals too) and cap temporary switches at
  30 days; its id is reserved so a definition file cannot switch it silently by redefining it; while it is on, a
  missing classifier score blocks (new `fail_closed` field). Child safety stays locked (D10).
- **Why it is secure now:** every change to the guard is attributable and tamper-evident (NIST AU-2, AU-9, AU-10,
  CM-5); "on" never silently means "not checked" (fail secure, NIST SC-24, SI-17); locked child safety unchanged
  (NIST AC-3).
- **Verification:** `cargo test -p nxdb` 80/80 unit + 2 process tests pass; `cargo clippy -p nxdb --all-targets
  -- -D warnings` clean (2026-12-12, cloud).

## 2026-12-12 — Sliced sketch file (NXDB-5c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-190, CWE-345, CWE-367, CWE-400, CWE-636 (avoided)
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `sliced.rs` (new), `store.rs` (`open_with`, `list_parts`, `check_store`,
  `load_sketches`), `router.rs` (`Index` sliced field, `sketch_pass`, `select_hybrid`, `bloom_index`), `compose.rs`,
  `mcp.rs` (`sliced_sketch` field), `bin/nxdb.rs` (`store slice`, `store slice-check`, `--sliced`)
- **What changed:** a new derived file per store holds every partition's Bloom filter as rows so the router can test
  them from disk. Every byte is read through the chunk-verified partition reader. The file names the exact store
  state it was built from (SHA-256 over every partition file name and Merkle root); a stale or foreign file is
  refused. Sizes (groups, m, k, words, member lists, segment lengths with checked multiplication, 4 GiB total) are
  validated before rows are read. A row that fails its hash check makes the query keep every partition (recall
  kept, error counted), never drop them. Build writes a new file only (temp + no-clobber publish); the file name is
  fixed; `--max-groups`, `--limit-queries` and `--sliced` are bounded or allow-listed.
- **Why it is secure now:** integrity of routing data (NIST SI-7), input validation and resource limits (SI-10,
  SC-5), fail-safe behaviour that cannot lose results (CWE-636 avoided), no overwrite or path tricks (CWE-367,
  CWE-22).
- **Verification:** `store::tests::sliced_sketch_parity_stale_and_tamper` (parity in RAM and disk for 1/4/64 groups,
  stale file refused in forced mode and reported in auto mode, tampered row refused in RAM mode and counted with
  recall kept in disk mode), 3 `sliced` unit tests; 79 unit + 2 process tests pass; clippy `-D warnings` clean;
  `slice-check` on the 1,313-partition bench store: 4,000 of 4,000 queries identical, 0 read errors
  (`research/data/nxdb5c/`). No new dependency.

## 2026-12-12 — Focal context composer
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-150, CWE-345, CWE-400; OWASP LLM01 (indirect prompt injection)
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `compose.rs`, `store.rs` (`read_docs`, `sketch_path`), `bin/nxdb.rs` (`compose`,
  `compose-bench`)
- **What changed:** a read-only composer that turns stored documents into model context. Stored text is treated as
  untrusted: control characters are replaced and the rendered block is labelled as data with chat-template markers
  (`<|`, `|>`, `<think>`, `[INST]`, `<s>` and their closing forms) broken up, so a stored document cannot close the
  caller's template. Every chunk carries its source and the partition's Merkle root; text is read only through the
  chunk-verified reader. Question size, budget, partitions, chunks and router settings are range-checked; ranking
  considers at most 4 x chunks candidates.
- **Why it is secure now:** input validation and resource limits (NIST SI-10, SC-5), integrity and provenance of
  retrieved data (SI-7), defence in depth against indirect prompt injection (OWASP LLM01). Residual risk: plain-word
  instructions inside retrieved text can still influence a model; tool permissions and guards must not depend on
  retrieved content.
- **Verification:** 6 composer tests (including an end-to-end store test with an injected `<|im_end|>` document);
  75 crate unit tests + 2 process tests pass; clippy `-D warnings` clean; `compose-bench` on the 1,313-partition
  store (`research/data/nxdb6/`); gitleaks clean. No new dependency.

## 2026-12-12 — Escalation policy, temperatures file, guard-model scores
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-367, CWE-400, CWE-682, CWE-835
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `escalate.rs`, `decision.rs` (`kind`, `is_valid`), `guards.rs` (`verdict_scores`),
  `bin/nxdb.rs` (`escalate`, `guards eval --verdict`)
- **What changed:** the escalation policy escalates at most once per request and treats a non-finite confidence as 0;
  `escalate decide` refuses a (model, kind) without a stored temperature unless `--raw` is given (fail closed). The
  temperatures file is capped (1 MiB, 1,024 entries), strictly typed (unknown fields refused), allow-listed and
  range-checked, and written through a create_new temp file (0600), fsync and rename. `verdict_scores` accepts only
  `qwen3guard/<slug>` keys with values in 0..=1 (at most 32, 1 MiB), so a guard-model verdict can never supply or
  override the score a locked guard (child safety, mass-casualty weapons) depends on; those still fail closed.
- **Why it is secure now:** bounded behaviour and fail-closed defaults (NIST SI-17, SC-5), input validation (SI-10),
  integrity of written configuration (CWE-367), locked guards unchanged (AC-3, owner decision D10).
- **Verification:** 69 crate unit tests + 2 process tests pass (4 new escalation tests, 2 new verdict tests);
  clippy `-D warnings` clean; `nxdb escalate eval` on the NXDB-27 decisions (`research/data/nxdb7/`); gitleaks clean.
  No new dependency.

## 2026-12-12 — Shared partition cache for concurrent agents
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-362, CWE-400, CWE-755, CWE-770, CWE-833
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `cache.rs`, `store.rs` (`read_and_match`, `set_cache_mb`, `concurrency`), `bin/nxdb.rs`
  (`--cache-mb`, `store concurrency`); `scripts/bench/concurrency_grid.sh` (benchmark only)
- **What changed:** an opt-in in-memory cache shared by all agents of one process. It is filled only through the
  chunk-verified partition reader, holds immutable values behind `Arc`, and is bounded by a byte cap (`--cache-mb`
  0..1,048,576; entries over the cap are never kept; per-partition use counters capped at 2^24 entries). A panicking
  loader releases waiting agents through a drop guard; a poisoned lock is recovered instead of propagating panics;
  evicted entries are freed outside the lock. Admission by use count only changes which partitions are cached, never
  what a query returns. Nothing is written to disk.
- **Why it is secure now:** integrity of shared data (NIST SI-7), no cross-agent tampering (SC-4), resource limits
  (SC-5, CWE-400/770), no deadlock or panic cascade between agents (CWE-833, CWE-755).
- **Verification:** 5 cache unit tests (token rules, LRU and cap, single flight with 8 threads and a panicking loader,
  admission under a scan, ageing) and `store::tests::cache_gives_the_same_matches` (no cache, roomy cache, tight
  bypassing cache: identical results); `store batch` parity on 2,000 + 300 queries vs the pre-NXDB-18 binary
  (`research/data/nxdb18/parity/`); crate tests 63 + 2 pass; clippy clean; gitleaks clean. No new dependency.

## 2026-12-12 — Write-wear budget and bounded write probe
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-190, CWE-362, CWE-367, CWE-400, CWE-459
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `wear.rs`, `write_probe.rs`, `storage.rs` (sysfs readers), `bin/nxdb.rs` (`probe-write`,
  `wear`, `--wear-ledger` on writers), `tests/wear_cli.rs`
- **What changed:** NXDB's own writes are counted per drive per day against a budget derived from the drive's rated
  endurance; background writers are refused over budget, operator jobs warn (refused with `--enforce-wear`); failed
  jobs stay charged. The write probe writes at most 64 MiB + 256 x 4 KiB within 60 s to a file created with
  O_CREAT|O_EXCL (existing files, folders and symlinks refused and untouched), 0600, removed on every path. The
  ledger is parsed with a 1 MiB cap, strict keys, allow-listed drive and day keys and ranged ratings, and written
  under a create_new lock through temp file + fsync + rename; counters saturate. Capacity and OS write counters are
  read from /sys with allow-listed names and capped reads.
- **Why it is secure now:** resource protection for the drive itself (NIST SC-5), fail-safe defaults (CISA Secure by
  Design), input validation of local state (SI-10, ASVS V5.1), race-free file creation and replacement.
- **Verification:** 6 unit tests (`wear`: dates, ratings, budget rules, hostile ledgers, lock wait and stale lock,
  volume keys; `write_probe`: cleanup, existing / symlink / dangling symlink refused, caps refused before any file is
  created, zero time cap) and a process test (charges equal bytes written; status is read-only; enforced job leaves
  no output and no charge); crate 56 + 2 tests pass; clippy clean; gitleaks clean. No new dependency.

## 2026-12-12 — Read-only MCP server for agents
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-117, CWE-209, CWE-347, CWE-400, CWE-532; OWASP LLM06
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `mcp.rs`, `bin/nxdb.rs` (`mcp`), `tests/mcp_stdio.rs`; `scripts/mcp/conformance_client.py`
  (test-only)
- **What changed:** new MCP server whose caller is a model (untrusted input that may carry prompt injection). Only
  read-only tools; stores, partition folder and trusted keys fixed by the operator's flags; every argument checked
  server-side against the tool's schema (unknown keys, types, ranges, enums, lengths); file names allow-listed per
  component, canonicalised and re-checked inside the folder (symlinks out refused); 4 MiB lines, 4,096-byte queries,
  at most 50 matches of 200 characters; fixed error codes; signature checks refused with no trusted keys; one JSON
  audit line per refusal on stderr with only fixed strings (no arguments, paths or query text).
- **Why it is secure now:** least agency and least privilege (OWASP LLM06, NIST AC-6, AC-3), input validation
  (SI-10, ASVS V5.1), resource limits (SC-5), audit of denials (AU-2, AU-3) without log injection or data leaks.
- **Verification:** unit tests `protocol_conformance`, `tools_work_and_refuse_bad_input` (traversal, absolute path,
  symlink escape, unknown key, out-of-range, `no_trusted_keys`); process test over pipes (one audit line, no `..` in
  it); official MCP Python SDK 2.3.0 client 11/11 including five refusals (`research/data/nxdb19/`); crate tests
  51/51; clippy clean; gitleaks clean. Test-only Python packages checked on OSV 2026-12-12 (mcp 2.3.0, anyio 4.16.0,
  httpx 0.29.0, pydantic 2.14.4, pydantic-core 2.50.5): no advisories. No new Rust dependency.

## 2026-12-12 — Routed store reads router state only through verified partitions
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-125, CWE-345, CWE-367, CWE-400
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `store.rs`, `router.rs` (encodings), `bin/nxdb.rs` (`store`, `route-bench --store`)
- **What changed:** sketches and topic counts are stored in partition segments and read back only through
  `PartitionReader` (Merkle root + per-chunk SHA-256); their decoders check magic, ranges and every length before
  allocating (sketch m 64..2^34 bits, k 1..32, exact length; topics: counts capped, words <= 64 KiB UTF-8, names
  allow-listed, ids in range and increasing, no trailing bytes); segment reads capped; partition files found only by
  the `p` + 6 digits + `.nxdbp` pattern; `store build` creates a new folder and writes via temp + no-clobber publish;
  sketch RAM cap with a topics-only fallback; CLI numbers bounded, query text <= 64 KiB.
- **Why it is secure now:** integrity of routing data (NIST SI-7), input validation and resource limits (SI-10,
  SC-5; OWASP ASVS V5.1), fail-safe fallback.
- **Verification:** 3 store tests (one flipped sketch byte -> open refused; RAM cap 0 -> topics path still finds the
  document; encodings refuse truncation, trailing bytes and k = 0); crate 48/48; clippy clean; 1,313-partition store
  routes identically to the corpus index on all 40 benchmark rows.

## 2026-12-12 — Signed partitions (origin, not only integrity)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-59, CWE-180, CWE-209, CWE-345, CWE-347, CWE-354, CWE-367, CWE-400, CWE-522,
  CWE-732
- **Severity:** n/a (new control)
- **Affected:** crates/nxdb `sign.rs`, `winacl.rs` (Windows), `bin/nxdb.rs` (`key`, `sign`, `verify --sig`)
- **What changed:** partitions can carry a detached Ed25519 signature over a domain-separated message (format tag,
  Merkle root, signing time, label). Verification is deny by default (only listed public keys), strict lowercase hex,
  refuses signing times more than 5 minutes ahead, and compares the signed root with the root recomputed from the
  manifest before and after the full chunk check. Key file created with `create_new`, 0600 / owner-only ACL, symlinks
  and foreign-owned keys refused, private key never printed. Signature and trust files size-capped, strict JSON.
- **Dependencies:** `ring =0.17.14` (latest stable), `windows-sys =0.61.2` (Windows only). OSV queried 2026-12-12 for
  every crate the change added to Cargo.lock (ring 0.17.14, untrusted 0.9.0, getrandom 0.2.17, cc 1.14.0,
  find-msvc-tools 0.1.18, shlex 2.0.1, wasi 0.11.1, windows-link 0.2.1, windows-sys 0.52.0 and 0.61.2,
  windows-targets 0.52.6 and its platform crates): no advisories.
- **Accepted risk:** no revocation list or expiry yet (remove a key from the trust list to distrust it); `ring` is not
  a FIPS 140-3 validated module.
- **Why it is secure now:** origin authentication of stored models and data (NIST SI-7, IA-9, SC-12; FIPS 186-5
  Ed25519; OWASP ASVS V6.2), least privilege on key material (AC-6).
- **Verification:** 3 unit tests (every signed field tampered -> `bad_signature`, key swap -> `bad_signature`, other
  content -> `root_mismatch`, untrusted key, future time, symlinked / garbage key, oversized and unknown-field
  signature files); crate 45/45; clippy clean; CLI smoke test; real TwIL-8B partition (5.35 GB) signed in 18 ms and
  verified (signature + all 364 segments) in 8.9 s; Windows ACL calls type-checked for x86_64-pc-windows-msvc in a
  scratch crate (ring cannot cross-build here; the PC run covers the full Windows build).

## 2026-12-12 — Router and benchmark inputs treated as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-117, CWE-209, CWE-367, CWE-400, CWE-682
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `router.rs`, `bin/nxdb.rs` (`route-bench`), `scripts/bench/prepare_dbpedia.py`
- **What changed:** corpus and query JSONL are streamed with caps (corpus 4 GiB / 1,000,000 lines, queries 64 MiB /
  100,000 lines, 64 KiB per line, 4,096 tokens per query); topic and shard names allow-listed (alphanumerics, `_`,
  `/`; a `../` name is refused by a test); `--sketch-bits` allow-listed to 1..32; the prep script parses CSV with
  `csv` only, caps fields and rows, allow-lists labels, refuses bad flag ranges and writes only new files (mode `x`).
- **Accepted risk:** the Bloom filters use a non-cryptographic hash (FNV). Crafted text can only add false positives
  (extra reads), never hide a partition; the hybrid reads at most 64 sketch matches before falling back to topics.
- **Why it is secure now:** input validation and resource caps (NIST SI-10, SC-5; OWASP ASVS V5.1); fail-safe
  behaviour of the filter (no false negatives).
- **Verification:** 3 router unit tests (hostile name refused, hybrid paths, Bloom bounds at 2/4/10 bits); crate
  42/42; `cargo clippy --all-targets` clean; prep script rejects `--known 0` with exit 2 and reproduces identical
  output hashes on a second run.

## 2026-12-12 — Decision report reads runtime output as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-682
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `decision.rs`, `bin/nxdb.rs` (`decide-eval`)
- **What changed:** the JSONL file is size-capped (64 MiB) before reading, records capped at 1,000,000 and options at
  255; a record with a non-finite or out-of-range number, probabilities that do not sum to 1, or an answer/choice
  index out of range is counted as invalid and never used; logs are clamped at 1e-12 before `ln`.
- **Why it is secure now:** input validation and fail-safe numerics (NIST SI-10; OWASP ASVS V5.1).
- **Verification:** 3 unit tests (perfect/over-confident calibration, temperature fit, invalid records); crate
  39/39; `cargo clippy --all-targets` clean.

## 2026-12-12 — Partition files and GGUF parser treat their input as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-117, CWE-125, CWE-190, CWE-209, CWE-345, CWE-367, CWE-400,
  CWE-459, CWE-787, CWE-1284
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `partition.rs`, `gguf.rs`, `bin/nxdb.rs` (pack, ls, verify, cat, gguf)
- **What changed:** partition and GGUF headers are parsed with hard caps (manifest 64 MiB, 65,536 segments; GGUF
  header 512 MiB, strings 16 MiB, arrays 16 Mi items, depth 2, 65,535 tensors, 4 dims, 2^48 elements), checked
  arithmetic, allow-listed names/kinds/attribute keys/value types, and layout checks (aligned, in bounds, ordered,
  non-overlapping; GGUF tensors sized by block type). Every chunk is hashed and checked before its bytes are
  returned; the Merkle root binds segment names, kinds, lengths, attributes and the chunk size. Writers create a temp
  file with `create_new`, sync it, and publish with a hard link that fails if the name exists (rename fallback only
  where hard links are unsupported); `cat --out` uses `create_new`; GGUF export is deleted unless its SHA-256 equals
  the source. Errors are one line with no file contents.
- **Accepted risk:** partitions are not signed yet, so a matching root proves consistency, not origin
  (TODO(security) NXDB-10b).
- **Why it is secure now:** NIST SI-7, SI-10, SC-5; OWASP ASVS V5.1, V12.3 (file paths).
- **Verification:** `cargo test` 36/36, `cargo clippy --all-targets` clean; hostile-header, tamper (rename, re-type,
  attribute edit, flipped data byte), no-overwrite and no-leftover-temp tests; TwIL-8B (5.35 GB) import, verify and
  export with matching SHA-256. No dependency added (serde, serde_json, sha2 unchanged; OSV check of 2026-12-12
  applies).

## 2026-12-12 — Second locked guard and expiring guard switches
- **Type:** hardening
- **CVE / CWE / advisory:** none
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `guards.rs`, `examples/guard-input-sample.json`
- **What changed:** built-in locked `mass-casualty-weapons` guard (classifier + router category, fails closed when
  the score is missing), the recommended option of an open owner decision; temporary switches capped at 1 minute to
  30 days that return to the guard's default on their own, with the return written to the hash-chained audit log as
  `system:expiry`; locked guards refuse temporary off too.
- **Why it is secure now:** deny by default and automatic expiry of temporary changes (NIST AC-3, AC-2(3), CM-3,
  AU-2/AU-10).
- **Verification:** `weapons_guard_is_locked_and_fails_closed`, `temporary_switch_expires_back_to_default_and_is_audited`
  pass; crate 36/36.

## 2026-12-12 — Second pass: filesystem type and tokens-per-pass inputs are bounded
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-117 (log/output injection), CWE-1284
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `storage.rs` (`fs_type`, `fs_traits`), `feasibility.rs` (`bound_with`), `bin/nxdb.rs`
- **What changed:** the filesystem type read from `/proc/mounts` is kept only if it is at most 32 characters of
  `[A-Za-z0-9._]`, otherwise it becomes `unknown`, so a crafted mount entry cannot inject text into JSON output or
  logs. `--tokens-per-pass` is range-checked (1..=64, finite) in the CLI and again in the library. Unknown
  filesystems get the most careful traits (no O_DIRECT assumed, no crash-consistency assumed).
- **Why it is secure now:** input validation at the trust boundary (NIST SI-10, OWASP ASVS V5.1); fail safe defaults.
- **Verification:** `cargo test` 24/24, `cargo clippy --all-targets` clean; gitleaks 8.28.0 over the repository: no
  leaks. No dependency changed (OSV check of 2026-12-12 still applies).

## 2026-12-12 — Initial NXDB crate hardening and dependency check
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-117, CWE-190, CWE-209, CWE-400, CWE-1284, CWE-1333
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb 0.1.0
- **What changed:** read-only, byte/time-capped probes; /sys device names allow-listed; typed, range-checked JSON with
  size caps; checked size arithmetic and release overflow checks; regex-free guard matching; locked child-safety guard
  (owner D10) that refuses disable/redefine/downgrade and fails closed on a missing classifier score; hash-chained
  guard audit log with sanitised actor text; one-line CLI errors.
- **Why it is secure now:** NIST AC-3, AC-6, AU-2/3/9/10, SC-5, SI-10; OWASP ASVS V5.1, V7.
- **Verification:** `cargo test` 20/20 pass; `cargo clippy --all-targets` clean; OSV.dev querybatch on all 21 locked
  crates.io packages on 2026-12-12 returned no advisories. serde 1.0.229 (the version nexus-engine pins) is marked
  yanked on crates.io, so this crate uses 1.0.230.

## 2026-12-12 — Accepted risk: TwIL-8B licence
- **Type:** accepted risk
- **CVE / CWE / advisory:** none
- **Severity:** licence, not a vulnerability
- **Affected:** TwIL-8B conversions (TWL rows)
- **What changed:** TwIL-8B is under the webAI Non-Commercial License 1.0. Converted copies are derivatives and may
  be used for non-commercial research and education only. Weights are never committed (`.gitignore` blocks
  `*.gguf`, `*.safetensors`, `*.dbrt`, `*.nxm`, `*.nexus`).
- **Why it is secure now:** licence recorded per model; no redistribution from this repository.
- **Verification:** `git ls-files | grep -E '\.(gguf|safetensors|dbrt|nxm|nexus)$'` returns nothing.

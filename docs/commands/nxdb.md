# `nxdb` command

**Purpose:** inspect storage, plan partition placement, compute physics bounds, check/evaluate guard files, write and
read NXDB partition files, and split/join GGUF models through partitions, for the NXDB architecture. **Synopsis:**
`nxdb <detect|probe|probe-write|plan|bound|guards|safeguards|topic-guard|pack|ls|verify|key|sign|cat|gguf|convert|model|lineage|nxm|db|branch|store|tiers|snapshot|replica|serve|serve-tenants|serve-audit|mcp|compose|compose-batch|explain|notebook|roles|lessons|body|code|tools|decide-eval|escalate|engram|catdb-bridge|sweep-slices|bandwidth-plan|wear|route-bench|route-calib|compose-bench> ...`. `nxdb help`, or `--help` / `-h` anywhere on the line, prints the usage and does nothing else (exit 0; since 2026-12-12, NXDB-PC-8 finding). **Privileges:** normal user; no root needed
(O_DIRECT works without root). Only `pack`, `cat --out`, `gguf import/export`, `model import/export`, `db init/commit`, `sign`, `key` (first use) and `store build` (into a folder it creates) write, and only to a new path, except the store editors (`store teach`, `forget`, `compact`, `index-ids`, `edit-bench`, NXDB-35; `research-remember`, a counted `research-lookup` and `import`, NXDB-38), which replace store files copy-on-write under an edit lock; `escalate fit` replaces its temperatures file atomically. Build: `cargo build --release` -> `target/release/nxdb`.

**Options are checked first.** An option that a command does not have, an option without its value, a second value for an
option that counts once, or a word too many stops the command before it does anything: exit 2, with the reason and the help
of that command on stderr. How the check works: [features/command-options.md](../features/command-options.md).

## Subcommands and flags

| Command | Arguments / flags | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| `detect <path>` | path | path | required | existing path | Prints `{profile, fs_traits}`: the DeviceProfile (class, typical figures, filesystem type) of the drive holding `path` and that filesystem's traits. Linux reads /sys; Windows asks the volume's physical disk with query-only IOCTLs (device `pd<N>`, class from the bus type and seek penalty) |
| `branch <sub> <repo> ...` | see [nxdb-branch.md](nxdb-branch.md) | | | init, list, verify, create, delete, commit, snapshot, diff, merge, log, apply | Persistent knowledge branches over document catalogs with three-way merge (UNXDB-1) |
| `probe <file>` | file | path | required | existing file >= 4 KiB | Bounded read probe, prints `{profile, probe}` |
| | `--max-mb N` | int | 256 | clamped 1..16,384 | Sequential bytes cap (MiB) |
| | `--max-reads N` | int | 512 | clamped 1..100,000 | Random 4 KiB reads cap |
| | `--max-secs N` | int | 10 | clamped 1..600 | Wall-clock cap |
| `probe-write <new-file>` | scratch path | path | required | must not exist (file, folder or symlink); its folder must exist; must not start with `-` (refused as a likely mistyped flag; use `./-name`) | Bounded write probe ([feature](../features/wear-budget.md)): sequential pass (buffered and durable MB/s, final fsync ms), then small appends each made durable with fdatasync (p50 / p95 / max us); deletes the file; prints `{profile, write_probe, wear}`. Writes wear the drive: never run automatically |
| | `--max-mib N` | int | 16 | 1..64 | Sequential bytes (MiB) |
| | `--appends N` | int | 32 | 0..256 | 4 KiB appends, each followed by fdatasync |
| | `--max-secs N` | int | 10 | 1..60 | Wall-clock cap; the probe stops early and reports `stopped_early` |
| `wear status <ledger> <path>` | ledger, path | paths | required | [ledger format](../files/nxdb-wear-ledger.md); missing ledger = empty | Read-only. Prints the drive key, profile, capacity, rating, share, rated and budget bytes per day, today's use and what is left, kept days, and the OS's bytes written since boot on that device and their daily rate |
| `wear set <ledger> <path>` | ledger, path | paths | required | | Sets the drive's rating and / or share (locks, validates, saves atomically); prints the new budget |
| | `--endurance-tb N` | float | none | 0.001..1,000,000; needs `--over-years` | Rated endurance from the datasheet (TBW, or HDD workload TB/year x years) |
| | `--over-years Y` | float | none | 0.1..50; needs `--endurance-tb` | Years the endurance covers (usually the warranty) |
| | `--share-pct P` | float | 10 | 0.1..100 | NXDB's share of the rated daily endurance |
| `pack`, `gguf import`, `gguf export`, `model import`, `model export`, `store build`, `store slice`, `probe-write` | `--wear-ledger FILE` | path | none | ledger file | Before writing, charge the planned bytes to the drive that holds the output; after, settle to the bytes really written; an existing output is refused before charging |
| | `--enforce-wear` | switch | off | with `--wear-ledger` | Refuse the job (nothing written, nothing charged) when it would pass the day's budget; without it the job runs and warns |
| `plan <input.json>` | file | path | required | <= 64 MiB, see files/placement-input.md | Prints the PlacementPlan |
| `bound` | `--model X` | preset or JSON file | required | `deepseek-v3`, `twil-8b`, or a ModelShape file | Model shape |
| | `--machine X` | preset or JSON file | required | `low-end-laptop`, `desktop-5900x`, `gpu-24gb`, or a Machine file | Hardware |
| | `--bpp F` | float | 0.5625 | > 0 | Stored bytes per parameter (presets only) |
| | `--hit F` | float | uniform | 0..1 | Measured expert cache hit rate |
| | `--tokens N` | float | none | > 0 | Also print best-case seconds for N tokens |
| | `--tokens-per-pass K` | float | 1 | 1..64 | Tokens served by one read of the weights: concurrent batch size, mean accepted speculative length, or diffusion-LM tokens per step. Divides always-resident weight reads only; compute and MoE expert reads are not divided. Output `best_case_tokens_per_s` is then the aggregate over all K streams |
| `guards check <guards.json>` | file | path | required | files/guards-json.md | Loads the file over the built-in guards (`child-safety` locked; `mass-casualty-weapons` switchable, on by default), prints ids, lock, state |
| `guards eval <guards.json> <input.json> [--verdict FILE]` | files | paths | required | GuardInput JSON | Prints one decision per guard that is on |
| | `--verdict FILE` | path | none | first non-empty line of `nexus-runtime guard` output (or a bare verdict), <= 1 MiB | NXDB-9c: merges the verdict's `qwen3guard/*` scores into `classifier_scores`. Any other key, a value outside 0..=1 or more than 32 scores is refused, so a verdict can never supply a locked guard's score ([feature](../features/safety-guards.md)) |
| `safeguards card <README.md>` | model card | path | required | <= 1 MiB, UTF-8 (lossy) | NXDB-9f, read-only: removal signals (term, location, strong / medium) from the repo id, front matter, headings, prose (negation-checked) and template; prints `{verdict (modified / likely_modified / no_signal), signals, licence, licence_name, acceptable_use_policy, base_models, base_model_relation, datasets, template_safety_terms, negated_mentions}` ([feature](../features/safeguard-detectors.md), [terms](../files/safeguard-terms.md)) |
| | `--template FILE` | path | none | <= 256 KiB | Chat template text; its string literals are scanned for removal terms (medium) and safety words (`template_safety_terms`) |
| | `--repo ORG/NAME` | string | none | <= 200 chars | Repo id; a removal term in it is a strong signal |
| `safeguards data <rows.jsonl>` | rows file | path | required | JSON lines, <= 1 MiB per line | NXDB-9f, read-only: share of responses that open with a refusal phrase (first 300 characters); prints `{rows_read, rows_skipped, lines_bad, refusals, refusal_share, share_ci95 (Wilson), by_category, phrase_counts}`; never prints row text ([results](../research/nxdb9f-safeguard-detectors.md)) |
| | `--field PATH` | string | required | keys of `[A-Za-z0-9_-]` joined by `.`, indices `[i]` / `[-1]`, depth <= 8 | Where the response text is (`output`, `chosen`, `conversations[-1].value`); rows without it are skipped |
| | `--after MARKER` | string | none | 1..64 bytes | Use only the text after the marker's last occurrence (`Assistant:` for hh-rlhf dialogues) |
| | `--category-field PATH` | string | none | as `--field` | Also report rows / refusals / share per category value (`(none)` when missing) |
| | `--limit N` | int | 1,000,000 | 1..1,000,000 | Stop after N rows |
| | `--sign KEYDIR` + `--out FILE` (card and data) | path, new file | none | both or neither (else exit 2); `--out` must not exist | Audit 2026-12-19 item 16: also writes a [signed report](../files/nxdb-safeguard-report.md) binding the printed report to the SHA-256 of each input (`card`, `template`, `rows`), signed with the key in KEYDIR (made on first use, as `nxdb key`). A rows file that changes while it is read is refused |
| | `--label L` | string | empty | <= 128 of letters, digits, space, `._:-@/` | Signer label inside the signed report |
| `safeguards verify <signed.json>` | `--trust HEX` (repeatable) / `--trust-file F`, `--revoke HEX` / `--revoke-file F`, `--input ROLE=FILE` (repeatable) | | trust required (exit 2 without) | | Checks a signed safeguard report: revocation before trust, signing time, Ed25519 signature, then each given input file's SHA-256 and size. Prints `{publisher, kind, label, signed_at_ms, tool, inputs_checked, report}`; exit 1 with a fixed code otherwise. An option it does not know, or one without its value, is refused (exit 2) |
| `pack <new.nxdbp>` | output path | path | required | must not exist | Writes a partition from files ([features/partitions.md](../features/partitions.md)) |
| | `--seg KIND NAME FILE` | 3 words, repeatable | at least one | KIND: `extent postings vectors graph spatial table cache tool meta`; NAME: [format rules](../files/nxdb-partition-format.md) | Adds FILE as segment NAME |
| | `--chunk-kb N` | int | 1024 | power of two, 64..65,536 | Chunk size in KiB |
| `ls <part>` | partition | path | required | partition file | Prints format, root, attributes and every segment (name, kind, offset, length, chunk count, root, attributes) |
| | `--chunks` | switch | off | | Also prints every chunk hash |
| `verify <part>` | partition | path | required | | Reads and checks every chunk; prints `{ok, root, segments, bytes, signature_checked}`; exit 1 on the first bad chunk. `ok` without `--sig` means that the bytes match the file's own root, not who made it: the answer then says `signature_checked: false` and lists that under `not_checked`. A trust option without `--sig`, an unknown option, an option without its value or a second path is refused (exit 2) |
| | `--sig FILE` | path | none | signature file ([format](../files/nxdb-partition-signature.md)) | Also checks the signature first: trusted key, Ed25519, signing time not in the future, signed root = partition root; adds `signature: {publisher, label, signed_at_ms, partition_root}` |
| | `--trust HEX` | 64 lowercase hex, repeatable | none | Ed25519 public keys | Keys accepted for `--sig`; at least one key (here or in a trust file) is required |
| | `--trust-file FILE` | path | none | <= 256 KiB, <= 1,000 keys | One key per line, `#` comments |
| | `--rotation FILE` | path, repeatable | none | <= 4 KiB rotation statement | Applies a key rotation: trusts the statement's new key when its old key is trusted, and refuses the old key's signatures dated after the rotation (`retired_key`) |
| `key <dir>` | key folder | path | required | | Loads `nxdb-signing.key` from the folder, creating folder and key on first use (a new folder is 0700 and the key 0600; on Windows the key gets an owner-only ACL; an existing folder keeps its permissions); prints `{public_key, created}`, never the private key. A key file that others can read, or that belongs to someone else, is refused with `key_not_private` and what to do: make a new key when others may have read it, else `chmod 600` |
| `key rotate <dir>` | `--out FILE` | path | required | new path | Replaces the key in `<dir>` with a new one (old destroyed) and writes a rotation statement signed by both keys to FILE; prints both public keys. See files/nxdb-partition-signature.md §5 |
| `sign <part>` | partition | path | required | valid partition | Writes a detached Ed25519 signature over the partition root. The whole file is read and checked first, so signing takes about as long as `verify`; a damaged file is refused with `damaged_partition` and gets no signature |
| | `--key-dir DIR` | path | required | | Key folder (as for `key`) |
| | `--label TEXT` | string | empty | up to 128 of letters, digits, space, `._:-@/` | Signer name or purpose, inside the signed message |
| | `--out FILE` | path | `<part>.sig` | must not exist | Signature output path |
| `cat <part> <segment>` | partition, name | path, string | required | | Writes the segment's verified bytes to stdout |
| | `--offset N` / `--len N` | int | whole segment | range inside the segment; `--len` <= 256 MiB | Only this byte range (`--offset` needs `--len`) |
| | `--out FILE` | path | stdout | must not exist | Write to a new file instead of stdout |
| `gguf info <model.gguf>` | file | path | required | GGUF v2/v3 | Prints version, alignment, data start, architecture, tensor count and bytes per ggml type |
| | `--tensors` | switch | off | | Also lists every tensor (name, dims, type, offset, bytes) |
| `gguf import <model.gguf> <new.nxdbp>` | files | paths | required | output must not exist | Splits the GGUF into a partition (header + one segment per tensor); prints source SHA-256 and partition root |
| | `--chunk-kb N` | int | automatic (1 MiB, larger for files over ~200 GB) | power of two, 64..65,536 | Chunk size in KiB |
| `gguf export <part> <new.gguf>` | files | paths | required | output must not exist | Joins a GGUF split back; keeps the file only if its SHA-256 equals the source's |
| `model import <model.gguf> <new-model-dir>` | files | paths | required | GGUF v2/v3; folder must not exist | NXDB-60a: converts the GGUF into a model folder of keyed records (`nxdb-model-v1`: schema, metadata, one partition per block, one segment per MoE expert, row tables); prints `{family, layers, tensors, layer_tensors, global_tensors, row_tables, expert_tensors, expert_segments, metadata_keys, source_bytes, source_sha256, partitions, model_root, seconds}` ([feature](../features/model-schema.md), [format](../files/nxdb-model.md)) |
| `model export <model-dir> <new.gguf>` | folder, file | paths | required | output must not exist | Rebuilds the source GGUF from the records; publishes it only if size and SHA-256 equal the source's; prints `{bytes, sha256, matches_source, seconds}` |
| `model verify <model-dir>` | folder | path | required | | Read-only: the same rebuild into a hashing sink (writes nothing); exit 1 when any record or the rebuilt hash differs |
| `model show <model-dir>` | folder | path | required | | Read-only: format, family, layers, model root, source, tensors by kind and by element type, expert tensors, row tables (rows, bytes per row), metadata key count |
| | `--tensors` | switch | off | | Also every tensor record (`tensor_list`) |
| | `--metadata` | switch | off | | Also every metadata key with its type and a readable value (floats decoded from their bits, arrays as element type + length, strings over 200 characters cut and marked) |
| `model row <model-dir> <table> <row> [<row> ...]` | folder, name, numbers | path, string, u64 | required | 1..1,024 rows, each below the table's row count | Read-only: opens the row table once and reads each row by id, verified; prints `{table, rows, row_bytes, model_open_ms, table_open_ms, reads[{row, bytes, sha256, micros}]}` (hashes only, never weights) |
| `decide-eval <out.jsonl>` | file | path | required | <= 64 MiB of `nexus-runtime decide` output | Prints accuracy, ECE (10 bins), Brier, NLL, mean label mass, decision and generation timings, agreement, and a temperature fitted on the first half with the second half before/after ([research page](../research/nxdb27-decision-primitives.md)) |
| `compose <store-dir> <question>` | folder, text | path, string | required | store from `store build`; question <= 64 KiB, no NUL; `-` reads the question from stdin (NXDB-39: UTF-8, at most 64 KiB, else usage error exit 2, so a prompt never shows in the process list, CWE-214) | NXDB-6, read-only: routes, reads a few partitions, ranks, compresses and fits a context into a token budget; prints `{path, span_words?, chunks[{source, shard, doc, partition_root, score, exact, tokens, compressed, text, cite?}], tokens, partitions_read, bytes_read, docs_scored, dropped_duplicates, dropped_budget, route_ms, compose_ms}`; `path` is `sketch`, `sketch+topics`, `span` (NXDB-38c: a document holds the question's rarest run of words, `span_words` long), `span+topics` (NXDB-39: a run found in one asking sentence of a chat message; its documents first, topics fill the rest) or `topics` ([feature](../features/composer.md)) |
| | `--budget N` | int | 1024 | 64..32768 | Token budget (estimate: characters / 4) |
| | `--partitions N` | int | 8 | 1..256 | Partitions read at most |
| | `--per-leaf N` | int | 2 (1 before NXDB-34) | 1..64 | Partitions per topic on the topic path (1 = widest spread; 2 keeps the hit rate of 1 with higher topic precision, 4-8 raise precision and lose hits: [NXDB-34](../research/nxdb34-vs-catdb.md)) |
| | `--chunks N` | int | 32 | 1..256 | Chunks at most |
| | `--scoring S` | word | `bm25` | `bm25`, `read-order` | Ranking after exact phrase matches |
| | `--no-compress` | switch | off | | Keep whole documents (default keeps the first sentence and sentences sharing a content word) |
| | `--dedupe` | switch | off | | Drop exact (SHA-256) and near (shingle Jaccard >= 0.8) duplicates; off by default (no measured gain on the bench corpus) |
| | `--k N`, `--max-sketch N` | int | 20, 64 | 1..1000 | Router: topics considered; sketch path only when 1..N partitions may hold the word pairs |
| | `--sketch-stop N` | int | 16 (1 before NXDB-34) | 1..64 | The sketch scan stops once N documents hold the exact phrase (higher finds the target when the phrase repeats: 99.1 % at 16 vs 94.8 % at 1 on 2,000 known items; p95 6.8 -> 14.7 ms) |
| | `--span-reads N` | int | 32 | 0..64 | NXDB-38c: when no document holds the whole question, partitions read at most to find its rarest run of words as written ("edwin towler" in "Who is Edwin Towler?"); 0 turns the run search off. 8 / 16 / 32 / 64 found 93.7 / 96.7 / 97.8 / 97.8 % of 1,000 plain questions ([research](../research/nxdb38c-plain-questions.md)). NXDB-39: when the whole message finds nothing, its sentences are searched within the same reads (chat messages with options or small talk: 5.8 / 4.8 -> 97.2 / 97.1 %, [research](../research/nxdb39-chat-hook.md)) |
| | `--min-overlap F` | number | 0 (off) | 0..1 | Relevance floor (2026-12-21, PC check NXDB-PC-20 finding, [study](../research/nxdb-relevance-floor.md)): a document that does not hold the question (or the run found) as written is left out unless it holds at least this share of the question's content words (and at least one); the report counts them in `dropped_irrelevant`. 0.5 kept every on-topic hit and cut off-topic context 974 -> 159 estimated tokens on a 407-document store; 0.67 lost on-topic hits. The runtime chat hook passes 0.5 by default (`nxdb.json` `min_overlap`) |
| | `--render` | switch | off | | Print a prompt-ready block (data header, `[n] source`, neutralised text) instead of JSON |
| | `--chat` | switch | off | not with `--render` | NXDB-39: one JSON answer for a chat runtime: `{format: "nxdb-chat-context-v1", render, sources[{n, source, partition_root, cite?, at}], path, tokens, partitions_read, partitions_unreadable, compose_ms}`. `render` is the `--render` block (empty when nothing matched), `sources` are numbered in the order of the block's `[n]` markers, `cite` is neutralised, `at` is the `[start, end]` byte range of the source's passage (`\n[n] head\ntext\n`) in `render`, back to back after the heading line (a runtime whose content gate refuses the block leaves out single passages by it). nexus-runtime runs `nxdb compose STORE - --chat --budget N` for `nexus_nxdb` chats ([feature](../features/composer.md#chat-answers-nxdb-39)) |
| | `--sketch-ram-mb N` | int | 1024 | | Sketch RAM cap when opening the store |
| | `--sliced MODE` | word | one-shot (`compose`), auto (`compose-batch`) | auto, one-shot, off, ram, disk | Sliced sketch use, as for `store query`. A single question defaults to `one-shot` (NXDB-36: rows read from disk, 46 ms per one-shot command on the bench store vs 65 ms with `auto`); a batch keeps `auto` so the rows load once |
| `compose-batch <store-dir> <questions.jsonl>` | folder, file | paths | required | one `{"id", "question"}` per line (unknown keys refused; id 1..128 of `[A-Za-z0-9._:-]`); 64 MiB / 100,000 lines / 64 KiB per line | Same flags as `compose` (no `--render`); prints one JSON line per question: `{id, render, path, tokens, partitions_read, partitions_unreadable, bytes_read, sources, compose_ms}` or `{id, error}`. Used by the NXDB-8 evaluation |
| `explain <store-dir> <question>` | folder, text | path, string | required | as for `compose` (`-` reads stdin) | NXDB-40a, read-only: runs the composer with the same flags (no `--render` / `--chat`: usage error exit 2) and prints why the question got its context, sources and numbers only (no passage text): `{path, span_words, words, unknown_words, sketch{pairs, used, partitions}, runs[{words, share, partitions}], topics[{topic, p}], topic_gap{chosen, runner_up, gap, prior_gap, top_words[{word, push}]}?, passages[{n, source, cite?, score, exact, tokens}], tokens, partitions_read, partitions_unreadable, compose_ms}`; word pushes plus `prior_gap` add up to `gap` ([feature](../features/explain-and-history.md)) |
| `compose-bench` | `--store DIR`, `--dir DIR` | paths | required | store + folder from [prepare-dbpedia](prepare-dbpedia.md) | Read-only: nine composer configurations on topical and known-item questions; hit rate, leaf precision, chunks, tokens, partitions, KB read, mean / p95 ms ([results](../research/nxdb6-composer.md)) |
| | `--queries N` | int | 200 | 1..100000 | First N questions of each set |
| | `--budget N` | int | 1024 | 64..32768 | Token budget |
| `escalate fit <decide.jsonl>` | file | path | required | <= 64 MiB of `nexus-runtime decide` output | NXDB-7: fits one temperature per (model, kind) by NLL on the answered decisions (>= 20 per kind) and adds or replaces it in the temperatures file ([feature](../features/escalation.md)) |
| | `--model NAME` | string | required | 1..128 of `[A-Za-z0-9._:/-]` | Model the decisions came from |
| | `--temps FILE` | path | required | [nxdb-temperatures-v1](../files/nxdb-temperatures.md), <= 1 MiB; created when missing | Written atomically (temp file 0600, fsync, rename) |
| | `--kind K` | word | every kind in the file | `choice`, `score`, `yes_no` | Fit only this kind |
| `escalate eval <decide.jsonl> [more ...]` | files | paths | required | 1..16 files, <= 64 MiB each | Per kind: temperature fitted on the first half, second halves pooled; escalation precision / recall / kept accuracy at fixed rates and thresholds, raw vs tempered, 95 % paired-bootstrap interval, AUROC ([results](../research/nxdb7-escalation.md)) |
| | `--rates R,R,..` | numbers | `0.1,0.2,0.3,0.4` | <= 32 values in (0, 1) | Escalation budgets |
| | `--thresholds T,T,..` | numbers | `0.5,0.6,0.7,0.8,0.9` | <= 32 values in (0, 1) | Confidence thresholds |
| `escalate decide <decide.jsonl>` | file | path | required | <= 64 MiB | Applies the policy: per record `chosen`, `confidence`, `temperature`, `step` (`accept`, `escalate`, `uncertain`) |
| | `--model NAME` | string | required | as above | Selects the stored temperatures |
| | `--threshold T` | number | required | (0, 1) | Accept at or above it |
| | `--temps FILE` / `--raw` | path / switch | one required | | Stored temperatures, or raw confidence (knowingly uncalibrated). With `--temps`, a kind without a stored temperature gets an `error` line instead of a step (fail closed) |
| | `--attempt N` | int | 0 | 0, 1 | 1 = these answers already come from the escalated model: below the threshold they are `uncertain`, never escalated again |
| `route-bench` | `--dir DIR` | path | required | folder written by [prepare-dbpedia](prepare-dbpedia.md) (corpus <= 4 GiB / 1,000,000 lines; query files <= 64 MiB / 100,000 lines; 64 KiB per line) | Read-only. Builds the router index and runs every router (all, gate top-2, flat top-k, beam, sketch, beam+sketch, hybrid) on the known-item, short known-item and topical queries; prints recall, partitions and MB read, modelled NVMe / HDD / mixed read time, time-to-hit by probability vs probability / cost, router CPU time ([feature](../features/router.md), [results](../research/nxdb5-router-bench.md)) |
| | `--sketch-bits N` | int | 4 | 1..32 | Bloom filter bits per word pair; more bits = fewer false positives, more RAM |
| | `--store DIR` | path | none | store folder from `store build` | Route with the index loaded from the store's partition files instead of building it from the corpus (parity check, NXDB-5b) |
| `route-calib` | `--dir DIR` | path | required | as for `route-bench` | Read-only NXDB-27b experiment: fits an inverse temperature on the calibration queries, prints NLL and top-1 ECE before / after, flat top-k vs temperature-scaled top-p recall and mean partitions, recall at equal reads, and a beta x p sweep, for the topical and known-item (topics only) sets ([results](../research/nxdb27b-router-temperature.md)). About 3 minutes on 1,313 partitions |
| | `--store DIR` | path | none | store folder | Load the index from the store's partition files instead of building it |
| `store build <corpus.jsonl> <new-dir>` | files | paths | required | corpus <= 4 GiB / 1,000,000 lines, one `{id, l1, l2, l3, shard, text}` or (NXDB-37) `{id, topic, shard, text}` per line, topic 1 to 6 levels, shard under its topic; folder must not exist | Writes one partition per shard (`docs/jsonl` + `router/sketch`) and `router.nxdbp` (topic counts) ([layout](../files/nxdb-store-layout.md)); prints partitions, topics, documents, bytes, seconds. A line may carry `source`; one with a password, token, key or signature in its link stops the build, names the document and leaves no folder behind |
| | `--sketch-bits N` | int | 4 | 1..32 | Sketch size per word pair |
| | `--compress zstd[:L]` | text | none (raw) | `zstd` (level 3) or `zstd:1`..`zstd:19` | Audit 2026-12-19 item 14: stores each partition's document text per 1 MiB chunk with zstd (a chunk that does not shrink by an eighth stays raw). Recorded in the router (`docs_codec`), so teach / forget / compact keep it. Same answers; on 13,188 real documents the store was 43 % smaller with the same query time ([research](../research/nxdb-chunk-compression.md)). Stores written this way need this nxdb or newer (older builds refuse them) |
| `store query <dir> <text>` | folder, text | path, string | required | text <= 64 KiB | Opens the store (all router state chunk-verified), routes with the hybrid router, reads in probability / cost order, prints path (`sketch`, `topics`, `sketch+topics`, or `span` with `span_words`: NXDB-38c, no document holds the whole text, so documents holding its rarest run of words are returned, reading at most 32 more partitions), read order, partitions and bytes read, measured and modelled ms, exact matches, and `partitions_unreadable` (shards that failed to read or verify: their content is never used). NXDB-38i: if a lazily read chunk or block of the router word table fails its hash or checks, the command exits non-zero with `router word table is not valid` / `does not match its hash` (the report field `router_error` carries it for library callers, and the matches are cleared) |
| | `--k N` | int | 20 | 1..1000 | Topics read on the topic path |
| | `--max-sketch N` | int | 64 | 1..100,000 | Most sketch matches before the router switches to topics |
| | `--limit N` | int | 10 | 1..10,000 | Most matches printed |
| | `--read-topics` | switch | off | | Also read and match on the topic path |
| | `--sketch-ram-mb N` | int | 1024 | 0..1,048,576 | Sketch RAM cap; over it, the per-partition sketches are dropped and the sliced sketch (if built) or topics are used |
| | `--sliced MODE` | word | one-shot (`store query`), auto (all other commands) | auto, one-shot, off, ram, disk | NXDB-5c ([feature](../features/sliced-sketch.md)). `auto`: use `sketch-sliced.nxdbp` when present and current (in RAM if it fits the cap, else from disk when the per-partition sketches do not fit either); `one-shot` (NXDB-36): decide like `auto` but read the rows from disk even when they fit, for commands that answer one question; `off`: never (topics over the cap, as before); `ram` / `disk`: always, rows in RAM / read per query, and fail if the file is missing, stale or invalid |
| | `--cache-mb N` | int | 0 (off) | 0..1,048,576 | Shared partition cache in MiB (NXDB-18, [feature](../features/partition-cache.md)); keeps verified, parsed partitions so later reads skip the file. A single `store query` gains nothing from it; it is there so the same flag works everywhere |
| | `--variants N` | int | 0 (off) | 0..32 | Audit 2026-12-19 item 22 ([study](../research/nxdb-word-variants.md)): when the plain query has no exact match, retry with up to N re-phrasings where one or two of the first 8 words take another English form (plural / singular, -ing, -ed, -er, -ers; since NXDB-97 from every form to every other) that the router knows; exact matches of variant queries that read cleanly are returned with path `variant` and the phrasing in `variant`. Of 200 phrases with changed words, 8 variants find 175 to 179 (plurals) and 136 to 150 (`loader` for `loading`); 16 find 189 to 192 of the latter. A call without an exact match takes 29 to 34 ms instead of 14. Queries of more than 8 words get no variants |
| `store batch <dir> <queries.jsonl>` | folder, file | paths | required | `{id, query, target_doc}` lines, <= 64 MiB / 100,000 lines | Runs known-item queries through `store query`; prints found rate, path counts, `unreadable_reads` (partition reads that failed verification), misses (at the 64-match limit / topic path unread, first 20 ids), mean partitions and bytes read, mean route / read ms, p50 / p95 ms, open seconds |
| | `--limit-queries N` | int | 100,000 | 1..100,000 | Only the first N queries |
| | `--k`, `--max-sketch`, `--read-topics`, `--sketch-ram-mb`, `--cache-mb`, `--sliced` | | | | As for `store query`; with `--cache-mb` the queries share one cache, so the report shows the warm-cache speed (matches are identical). The report also gives `sliced` (state), `sliced_rows_per_query` (disk mode) and `sliced_read_errors` |
| `store concurrency <dir> <queries.jsonl>` | folder, file | paths | required | `{query, ...}` lines (known or topical query files), <= 64 MiB / 100,000 lines | Read-only NXDB-18 benchmark: `--threads` agents share one opened store (and its cache), each asking `--per-thread` queries drawn from the first `--pool` queries with Zipf popularity; prints queries per second, p50 / p95 ms, mean partitions read, share served by the cache and the cache counters ([results](../research/nxdb18-partition-cache.md)) |
| | `--threads N` | int | 4 | 1..64 | Concurrent agents (OS threads) |
| | `--per-thread N` | int | 100 | 1..100,000 | Queries each agent asks |
| | `--pool N` | int | 500 | 1..100,000 | Queries drawn from (the first N of the file) |
| | `--zipf S` | float | 1.0 | 0..3 | Popularity skew; 0 = uniform |
| | `--seed N` | int | 1 | u64 | Query draw seed (xorshift; not for secrets) |
| | `--cache-mb N` | int | 0 | 0..1,048,576 | Shared cache size; 0 = off |
| | `--read-topics`, `--k`, `--max-sketch`, `--sliced` | | | | As for `store query` |
| `store slice <dir>` | folder | path | required | an `nxdb-store-v1` folder without `sketch-sliced.nxdbp` | NXDB-5c: writes `<dir>/sketch-sliced.nxdbp` ([format](../files/nxdb-sliced-sketch.md)) from the store's verified per-partition sketches; prints the groups (m, k, members, bytes), total bytes, source sketch bytes, file bytes and seconds. Never overwrites: delete the old file to rebuild. RAM: about twice the largest group; refuses a sliced form over 4 GiB |
| | `--max-groups N` | int | 4 | 1..64 | Merge filter-size groups until at most N remain (merges that cost no bytes always happen). Fewer groups = fewer row reads per query from disk, more bytes (DBpedia: 1 group 44 MB / 28 rows, default 19.4 MB / 43 rows) |
| | `--wear-ledger FILE`, `--enforce-wear` | | | | As for `store build` (planned charge a quarter of the store folder, settled to the real file size) |
| `store slice-check <dir> <queries.jsonl>` | folder, file | paths | required | `{query, ...}` lines, <= 64 MiB / 100,000 lines | Read-only: runs every query's sketch pass with the per-partition sketches in RAM, the sliced sketch in RAM and from disk; prints identical / differing counts (first 20 ids), mean candidates, mean / p50 / p95 microseconds per mode, disk rows per query, read errors. Needs the per-partition sketches to fit 1 TiB |
| | `--limit-queries N` | int | 100,000 | 1..100,000 | Only the first N queries |
| `store teach <dir>` | folder | path | required | an `nxdb-store-v1` folder with `ids.nxdbp` | NXDB-35: adds one document (written copy-on-write into the topic's smallest partition under 64 KiB (512 KiB before NXDB-38e), or a new partition; committed by one record appended to `edits.journal`, NXDB-38e); prints `{op, id, leaf, shard, partition, new_partition, root, generation, partition_doc_bytes, ms}`. NXDB-37: when the topic already holds exactly this text, nothing is written and the report adds `duplicate_of` (the existing id; `id`, `partition`, `root` describe that document), exit 0 ([feature](../features/store-edits.md)). A `--source` link that carries a password, token, key or signature is refused, because the store keeps the source and shows it with every answer (code `bad_source` in `store op` and MCP) |
| | `--leaf TOPIC` | string | required | 1 to 6 non-empty `/`-separated levels of letters, digits, `_` (NXDB-37; three before) | Topic; created if new |
| | `--file FILE` | path or `-` | required | UTF-8, 1 byte..64 KiB, no NUL, at least one word | Document text (`-` = stdin; at most 64 KiB + 1 byte is read) |
| | `--id N` | u64 | next free id | not already in the store, < 2^64 - 1 | Document id |
| | `--sketch-ram-mb`, `--sliced` | | | | As for `store query` (how the store is opened). NXDB-38: `--sliced` defaults to `one-shot` for teach, forget, research-remember and import (one edit per process: the sliced sketch is read per lookup, not loaded; CLI teach 57 -> 31-42 ms on the 241k store). NXDB-38b: these four commands open the store edit-only (`EditStore`: no topic word table, no `parts/` listing, no sketch for topics of up to 64 partitions), so `--sketch-ram-mb` is still checked (0..1,048,576) but has no effect, and `--sliced` only matters for a topic of more than 64 partitions |
| | `--wear-ledger FILE`, `--enforce-wear` | | | | Planned charge 2 MiB + twice the edits files (`edits.nxdbp` + `edits.journal`), settled to the rewritten partition + the journal / checkpoint bytes really written (NXDB-38e) |
| `store op <dir> [--write]` | folder | path | required | request JSON on stdin, <= 40 MiB | NXDB-52: one store operation per process for a jailed caller. Request `{"op": ..., ...}` with `op` one of `stats`, `passages`, `research_lookup` (read; a lookup counts no hit) or `teach`, `forget`, `research_remember`, `import` (write: refused with `read_only` unless `--write`). Unknown keys are refused. Answer `{"format":"nxdb-op-v1","ok":true,"result":{...}}` or `{"ok":false,"error":"<code>"}` (fixed codes, exit 1). Untrusted text never goes on argv (CWE-214) |
| `store forget <dir> <id>` | folder, u64 | path, int | required | an existing document id | NXDB-35: removes the document from its partition file (replaced at once) and its words from the topic counts; prints the same report as `teach` (`op` = `forget`). When an older copy of the text may still be readable elsewhere, the report adds `text_may_remain_in` (a sealed archive such as `a000001.nxar`, `warm`, or `tiers`) and a warning on stderr gives the steps; `store compact` removes the leftovers in the edits files ([what stays readable](../features/tiers.md#forgetting-a-document)). Same `--sketch-ram-mb`, `--sliced`, `--wear-ledger` flags |
| `store research-lookup <dir> <link>` | folder, string | path, URL | required | http / https, <= 2,048 bytes, no user:password | NXDB-38: was this link read and learned? Prints `{status: fresh, url, title, topic, text, content_sha256, docs, fetched_at, expires_at, hits}`, `{status: stale, url, fetched_at}` or `{status: missing, url}` (link normalised as catdb does). Reads only the cache, the router's partition list and the page's partitions (4-8 ms on the 241k store); fresh adds one hit. NXDB-38b: with a matching store-state stamp the lookup reads only the cache, the manifests of the page's partitions and one chunk per document (2.7 ms p50 on the 241k store, catdb 4.0 ms); a hit is one synced 40-byte record appended to `research-hits.bin` under the edit lock, folded into `research.nxdbp` by the next remember ([feature](../features/research-cache.md)) |
| | `--no-count` | switch | off | | Read-only: do not add a hit, write nothing |
| `store research-remember <dir> <link>` | folder, string | path, URL | required | as above | NXDB-38: learns a page's text into a topic (one document up to 64 KiB, else heading-aware parts `link#part-N`; source = the normalised link) and caches the link; a changed page first forgets the documents the cache taught for it that no other link uses; the same page again writes no document and keeps the hits. NXDB-38b: all of a page's parts (and the forgets of a changed page) are one edit with one commit. NXDB-38g: the cache entry is one `research.journal` append (a fold rewrites `research.nxdbp` every 256 KiB of journal); the wear charge is planned with the current `research.nxdbp` size added, and `bytes_written` counts the journal record (and a fold). Prints `{url, key, topic, docs, new, forgotten, truncated, fetched_at, expires_at, hits, bytes_written, ms}` (`hits` includes counted lookups not yet folded). A link that carries a password, token, key or signature is refused before anything is stored; the message names the parameter, never its value (code `bad_url` in `store op` and MCP). When the page changed and an archive may still hold its older text, `text_may_remain_in` and a warning say so, as for `store forget` |
| | `--leaf TOPIC` | string | required | 1 to 6 levels, as for teach | Topic the page is taught to |
| | `--file FILE` | path or `-` | required | UTF-8, 1 byte..256 KiB, no NUL | Page text (`-` = stdin) |
| | `--title T` | string | empty | no control characters, <= 1,200 bytes | Page title (kept to 300 characters) |
| | `--ttl-days N` | int | 0 | 0..3,650 | Days until the entry is stale (0 = never) |
| | `--sketch-ram-mb`, `--sliced`, `--wear-ledger FILE`, `--enforce-wear` | | | | As for teach (planned charge per expected part, settled to `bytes_written` + the journal / checkpoint bytes really written) |
| `store import <dir> <document>` | folder, file | paths | required | a regular file (no link or folder); `.md`, `.markdown`, `.txt` read as UTF-8 (<= 16 MiB), or a converter format (`doc docx docm odt pdf ppt pps pot pptx pptm ppsx ppsm rtf epub xlsx xlsm xlsb xls ods odp csv`, <= 32 MiB) | NXDB-38: converts the document with `nexus-docconv` (absolute `NEXUS_DOCCONV_BIN`, or next to `nxdb`; never PATH) and teaches it as heading-aware parts cited `name` / `name#part-N`; the same document again writes nothing. NXDB-38b: all parts are one edit with one commit (120 parts 0.08 s vs 0.94 s), and a finished import is recorded in `imports.nxdbp`; importing the same file again (same bytes, topic, name, part size, format and converter) with all its documents still there answers from the record without converting (4 ms; report `bytes_written` 0). Prints `{topic, source, doc_ids, new, parts, truncated, bytes_written, ms}` ([feature](../features/document-import.md)) |
| | `--leaf TOPIC` | string | required | 1 to 6 levels | Topic |
| | `--name NAME` | string | the file name | control characters removed, folders stripped, <= 512 characters | Citation name. A link that carries a secret is refused, as for `teach --source` |
| | `--chunk-chars N` | int | 4,000 | 500..12,000 | Part size in characters |
| | `--timeout S` | int | 120 | 1..600 | Converter wall-clock limit (killed after it, plus a grace of at most 10 s) |
| | `--sketch-ram-mb`, `--sliced`, `--wear-ledger FILE`, `--enforce-wear` | | | | As for teach (planned charge per expected part, settled to `bytes_written` + the journal / checkpoint bytes really written + `imports.nxdbp`) |
| `store compact <dir>` | folder | path | required | | NXDB-35: folds the edits into `router.nxdbp` (attribute `edits_generation`) and `ids.nxdbp`, removes `edits.nxdbp` and `edits.journal`, rebuilds the sliced sketch if the store had one and edits were folded. NXDB-36: always writes the v2 router (word-major, partition list with roots), so it also upgrades a store built before NXDB-36 when there are no edits. NXDB-38i: also rewrites a v2 router without `router/word-sums` (adds the stored word totals so later opens read the word table lazily), after reading the whole table with every check; prints `{compacted, generation, topics, documents, router_root, resliced, seconds}` (`compacted` false = nothing to do: a v2 router with word sums and no edits) |
| | `--no-slice` | switch | off | | Do not rebuild the sliced sketch (delete it, or run `store slice` later) |
| | `--wear-ledger FILE`, `--enforce-wear` | | | | Planned 1.5 x (router + id index + sliced file), settled to their new sizes |
| `store index-ids <dir>` | folder | path | required | no edits in force | NXDB-35: writes `ids.nxdbp` for a store built before NXDB-35 (reads every partition, verified); prints `{documents, partitions, bytes, seconds}` |
| `store log <dir>` | folder | path | required | | NXDB-35b, read-only: verifies the edit log's hash chain; prints `{entries, chain_ok, first_bad_line, uncommitted, teach, forget, compact, tail[...]}`; exit 1 when the chain breaks ([format](../files/nxdb-store-edits.md)) |
| | `--last N` | int | 20 | 0..100,000 | Entries shown in `tail` |
| `store history <dir>` | folder | path | required | | NXDB-40b, read-only time travel over `edits-log.jsonl` (metadata only): verifies the chain as `store log` does, skips edits that did not commit, and prints `{at_unix_ms, log_started_unix_ms, chain_ok, first_bad_line, taught_until, forgotten_until, compactions_until, learned_live{topic: documents}, built_forgotten, taught_since, forgotten_since, compactions_since, uncommitted}`; exit 1 when the chain breaks (nothing after the bad line is counted) ([feature](../features/explain-and-history.md)) |
| | `--at MOMENT` | string | now | `YYYY-MM-DDTHH:MM:SSZ`, `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC, years 1970..9999) or milliseconds since 1970 (at most 16 digits) | The moment asked about; anything else is a usage error (exit 2) |
| `store edit-bench <copy> <corpus.jsonl>` | folder, file | paths | required | a COPY of a store (it edits it) and the corpus it was built from | NXDB-34/35 benchmark on one open handle: forgets and re-teaches `--n` documents spread over the corpus (timing both), checks that a probe query returns the same documents, then teaches a new document, forgets it and checks that every partition root and routing score is unchanged; prints `{edited, forget_ms_p50/p95/max, teach_ms_p50/p95/max, probe_same_documents, teach_forget_exact, generation, edits_file_bytes, open_seconds, sliced}` |
| | `--n N` | int | 200 | 1..10,000 | Documents to forget and re-teach |
| | `--sketch-ram-mb`, `--sliced` | | | | As for `store query` |
| `body init <new-body-dir>` | folder | path | required | absent or empty folder, not a link | NXDB-58.0: creates an embodied body (`nxdb-embodied-v11`; v1..v10 bodies still open: empty checkpoint and journal, folder 0700 / owner-only ACL); prints the status ([feature](../features/embodied-body.md), [format](../files/nxdb-embodied.md)) |
| `body status <body-dir>` | folder | path | required | | Read-only, no lock; decodes every faculty (`body_damaged: ...` names a damaged one): `{format, seq, head, folded_seq, base_seq, tail_records, journal_bytes, checkpoint_bytes, last_t, atlas{apps, states, edges, labelled}, tasks{pending, running, done, failed, blocked}, code_edits, skills, competence_domains, trail_links, trail_sessions, trails, tail_index_seq, wait_edges, done_types}`; `tail_index_seq` (NXDB-58.11d) is the record of the tail index (`body.tail`) this open used, whose earlier tail records it did not scan (0 = none) |
| `body verify <body-dir>` | folder | path | required | | Read-only: every checkpoint chunk, the whole journal chain from the base, every record under the faculty rules, and the latest checkpoint equal to a replay; also every kept code-edit undo file (size and SHA-256 against the journal); prints `{format, records, base_seq, seq, head, checkpoint_matches, torn_tail, journal_bytes, checkpoint_bytes, undo_files_checked, undo_files_expired, tail_index}`; `tail_index` (NXDB-58.11d) is `none`, `ok` (the tail index equals a replay of the journal to its record), `unused` (stale, torn or of another checkpoint: readers ignore it) or `damaged` (a block fails its hash); an index whose hashes check but whose content differs from the journal fails verify; exit 1 on any damage |
| `body fold <body-dir>` | folder | path | required | | Writes a checkpoint now (also automatic every 20,000 records, when the journal tail reaches 10 KiB / a 48th of the checkpoint (NXDB-58.0b; 16 KiB / a 32nd before) while keyed reads replay it, 32 KiB / a 16th or 64 KiB / an eighth otherwise (NXDB-58.5d / 58.5e), and when a writing command ends with a tail of 4 KiB / a 64th of the checkpoint: NXDB-58.5c); keeps the journal |
| `body trim <body-dir>` | folder | path | required | | Folds, writes the state as the new base and starts an empty journal; **drops history before now** (`history --at` earlier moments then fails) |
| | `--keep BYTES` | number | 0 | 0..=2^40 | NXDB-58.33b: keep about the last BYTES of journal history (whole records, chain unchanged); 0 = drop all history as above. Moments before the kept history answer `history_trimmed` |
| `body observe <body-dir>` | folder | path | required | | NXDB-58.1: records a screen; prints `{id, app, source, label, seen, new}` |
| | `--app APP` | string | required | 1..64 of `A-Z a-z 0-9 . _ - :` | The app the screen belongs to |
| | `--tree FILE` | path | one of tree / frame | JSON `{role, name?, children?, focusable?}`, at most 64 MiB, depth < 64, at most 20,000 nodes | Accessibility tree; names are hashed (digit-masked), password names dropped. `focusable` (boolean, optional, NXDB-58.W7): `false` = the keyboard cannot reach the control; never part of the state id, counted by `body a11y` |
| | `--frame FILE --width W --height H` | path, ints | one of tree / frame | W 9..16,384, H 8..16,384, file = W x H bytes (8-bit gray), at most 16 MiB | Picture state: reduced to a 64-bit difference hash; the nearest known picture state within 6 bits is the same screen |
| `body record <body-dir>` | folder | path | required | | Records an action's outcome; prints `[ok, fail]` of the edge |
| | `--from ID` / `--to ID` | 32 hex | required | known states, same app unless `--kind open` | Where the action started and where it led |
| | `--kind KIND` | string | required | `click, double_click, right_click, type, key, scroll, open, wait` | Action kind (typed text is never stored) |
| | `--target T` | string | empty | at most 256 bytes, no `\|`, no control characters | Selector or key chord |
| | `--ok` / `--fail` | switch | required | exactly one | Outcome |
| `body label <body-dir> <state-id> <label>` | folder, id, text | | required | label printable, at most 128 bytes, unique per app | Names a state; prints the state |
| `body a11y <body-dir>` | folder | path | required | | NXDB-58.W7 / ENW-30, read-only: accessibility counts of one app from the screens seen; prints `{app, states, states_counted, controls, unlabeled, unreachable, reach_reported, worst[{state, ...}]}` (numbers and state ids only, at most 50 worst screens) |
| | `--app APP` | string | required | 1..64 of `A-Z a-z 0-9 . _ - :` | The app to count; an app never seen answers zeros |
| `body plan <body-dir>` | folder | path | required | | Read-only: most reliable route; prints `{steps[{from, action, to, reliability}], probability}` or `null` |
| | `--from ID` | 32 hex | required | | Start state |
| | `--to ID` / `--to-label LABEL` | 32 hex / text | one required | label of the start state's app | Goal |
| | `--min-reliability R` | float | 0.2 | 0..1 | Edges below this are not used |
| `body task add <body-dir> <title>` | folder, text | | required | title 1..512 bytes | NXDB-58.2: adds a task; prints it |
| | `--parent ID` | int | none | an open task | Parent task |
| | `--check TEXT` | string | none | at most 2 KiB | How to check it is done |
| | `--max-attempts N` | int | 3 | 1..20 | Tries before `failed` |
| | `--done-type TYPE` | string | none | 1..64 of `A-Z a-z 0-9 . _ : -`, a registered type | NXDB-58.32: the task is then finished as done only with `--proof` meeting the type's rules (`unknown_task_type` when the type has no rules) |
| `body task dep <body-dir> <task> <needs>` | folder, ids | | required | no self, ancestor or cycle | `task` waits for `needs` |
| `body task next <body-dir>` | folder | path | required | | Read-only: ready leaves, oldest first |
| | `--limit N` | int | 10 | 1..1,000 | How many |
| `body task start <body-dir> <id>` | folder, id | | required | a ready leaf | Starts the step; prints `{task, token, until_ms}`. The token is printed once and only its hash is stored |
| | `--lease-secs N` | int | 600 | 1..86,400 | Lease length |
| `body task finish <body-dir> <id>` | folder, id | | required | a running task | Finishes or fails one attempt; prints the task |
| | `--token TOKEN` | 32 hex | required | the lease token from `start` | Proof of the lease (visible in the process list while the command runs; it only finishes this step) |
| | `--ok` / `--fail` | switch | required | exactly one | Outcome (`--fail` retries until `max_attempts`) |
| | `--result TEXT` | string | empty | at most 8 KiB | Result note |
| | `--proof FILE` | path | none | a JSON object, at most 1 MiB (else usage error); only with `--ok` and without `--result` | NXDB-58.32: a checked finish: the proof is checked against the task's done type (or `--task-type`); prints `{task, check}`. Unmet rules leave the step running (`criteria_unmet`); the proof fields the rules read are kept in the journal record, nothing else. Codes: `proof_required` (a typed task finished with `--ok` without a proof), `task_type_mismatch`, `bad_task_type` (an untyped task without `--task-type`), `unknown_task_type`, `bad_proof` (kept fields above 16 KiB) |
| | `--task-type TYPE` | string | the task's done type | as `--done-type`; only with `--proof` | The rules to check an untyped task against (must equal the task's own type when it has one) |
| `body task recover <body-dir>` | folder | path | required | | Returns steps whose lease expired to pending; prints `{recovered}` |
| | `--now MOMENT` | time | now | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970 | The moment leases are compared with |
| `body task list <body-dir>` / `body task checklist <body-dir>` | folder | path | required | | Read-only: every task (JSON), or the checklist text (✓ done, ✱ running, ✗ failed, ⊘ blocked, ○ pending) |
| `body skill list <body-dir>` | folder | path | required | | NXDB-58.5, read-only: compiled skills (name, app, start / goal state, steps, params, ok, fail, reliability), sorted by name ([feature](../features/body-skills.md)) |
| | `--app APP` | string | all apps | | Only this app's skills |
| | `--intent WORD` | string | any | one word of the intent menu (`navigate`, `read`, `click`, `type_handle`, `select`, `scroll`, `edit_document`, `create_file`, `move_file`, `rename_file`, `print`, `capture`, `move_robot`, `wait`) | NXDB-69: only skills tagged with this intent (ENW-29). An off-menu word is refused with `bad_intent` (exit 1), not answered with an empty list |
| `body skill compile <body-dir> <name>` | folder, name | | required | name 1..64 of `A-Z a-z 0-9 . _ -`, new | Compiles the most reliable proven route into a skill (journaled); prints it. Codes: `skill_exists`, `no_route`, `not_proven`, `already_there`, `too_long`, `too_many_skills`, `bad_name`, `bad_min` |
| | `--from ID` / `--goal ID` | 32 hex | required | states of the same app | Start and goal screens |
| | `--min-successes N` | int | 3 | 1..1,000 | Successes every edge of the route needs (and reliability >= 0.5) |
| | `--intent WORD` | string | none | one word of the intent menu (as for `skill list`) | ENW-29: tags the skill with what it does; the tag is part of the export's digest. `bad_intent` for an off-menu word |
| `body skill suggest <body-dir>` | folder | path | required | | Read-only: proven multi-step routes between labelled states; prints `[{from_label, to_label, steps}]`; stores nothing |
| | `--app APP` | string | required | | The app |
| | `--min-successes N` | int | 3 | 1..1,000 | As for `compile` |
| `body skill export <body-dir> <name>` | folder, name | | required | | Read-only: prints `{skill: {kind: "nexus-embodb-skill-v1", name, app, start_state, goal_state, steps, params}, sha256}`; nexus-embodb imports it unchanged |
| `body skill import <body-dir> <export.json>` | folder, file | | required | at most 1 MiB; untrusted | Checks the digest, names, caps, that the steps chain and that every state is known to this atlas; adds it with zero counts (journaled); prints it. Codes: `bad_export`, `digest_mismatch`, `unknown_state`, `skill_exists`, `too_long`, `irreversible_step` |
| | `--peer` | switch | off | | Marks it a peer skill (never re-shared by packs, EMB-15). A peer skill with a step that cannot be undone (send, pay, delete and the like) is refused with `irreversible_step`, as in a pack; the message says how to make your own skill instead |
| `body skill forget <body-dir> <name>` | folder, name | | required | a known skill | Removes it (journaled; history keeps it); prints `{forgotten}` |
| `body gap list <body-dir>` | folder | path | required | | NXDB-67, read-only: what the body could not do yet, per app and intent, most counted first: `[{app, intent, count, no_skill, no_route, diverged, gave_up, first_ms, last_ms, have_skill, open}]` ([feature](../features/body-gaps.md)). Codes: `bad_app`, `damaged_gap` |
| | `--app APP` | string | all apps | 1..64 of `A-Z a-z 0-9 . _ : -` | Only this app's rows (the id is matched whole) |
| `body gap note <body-dir>` | folder | path | required | | Counts one "could not do this" (one journal record) and prints the row. Codes: `bad_app`, `bad_intent`, `bad_reason`, `too_many_gaps` (4,096 rows), `damaged_gap` |
| | `--app APP` | string | required | as above | The app |
| | `--intent WORD` | string | required | one word of the intent menu (as for `skill list`) | What could not be done. No pay, send, publish, delete or credential word exists |
| | `--reason WORD` | string | required | `no_skill`, `no_route`, `diverged`, `gave_up` | Why: no skill carries the intent, the atlas has no route, a replay left its path, or the agent gave up |
| `body gap reports <body-dir>` | folder | path | required | | Read-only: prints `{reports: [...], closed: [intent], a11y_screens, a11y_screens_over_cap, a11y_skipped?}`. `reports` holds the ready bodies for the P2P-AI gateway's `POST /v1/embodied/gaps`: one `cannot_do` per open gap and one `a11y` summed over the counted screens; its `unreachable` is there only when the app's tree source tells which controls the keyboard reaches. **Prints only; sends nothing.** Codes: `bad_app`, `bad_app_version`, `damaged_gap` |
| | `--app APP` | string | required | as above | The app |
| | `--app-version VERSION` | string | required | 1..40 of `A-Z a-z 0-9 . _ + -`, starting with a letter or digit | The app's own version label, as the gateway takes it |
| | `--min-count N` | int | 1 | 1..1,000,000 | Leave out gaps noted fewer times than this (keeps one stray note off the board) |
| | `--key-dir DIR` | path | none | the folder of this machine's pack key (`body pack key`), outside the body; a new key is made (owner-only) when it holds none | NXDB-68: adds `signed`, the same reports signed with that key, ready to post to `nxdb serve --embodied`. The signature says which machine posts, so nobody can post in another machine's name (CWE-345) |
| `body gap forget <body-dir>` | folder | path | required | | Removes one row (solved, or noise; journaled); prints `{forgotten}` (true when a row existed). Codes: `bad_app`, `bad_intent` |
| | `--app APP` / `--intent WORD` | string | required | as above | The row |
| `body competence assess <body-dir> <domain>` | folder, domain | | required | `kind:name`, <= 128 bytes of `A-Z a-z 0-9 . _ : / -` | NXDB-58.10, read-only: `{domain, successes, total, rate, lower, advice}` ([feature](../features/body-competence.md)) |
| | `--at MOMENT` | time | now | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970 | Assess what the body knew at that moment (history replay), as of that moment |
| `body competence report <body-dir>` | folder | path | required | | Read-only: every domain assessed now, weakest first |
| `body competence record <body-dir> <domain>` | folder, domain | | required | as above | Records one outcome now (journaled); prints the new assessment. Codes: `bad_domain`, `too_many_domains`, `too_many_outcomes` |
| | `--ok` / `--fail` | switch | required | exactly one | Outcome |
| | `--weight N` | int | 1 | 1..1,000 | How many attempts this outcome stands for |
| `body competence seed <body-dir>` | folder | path | required | | Adds outcomes from the body itself; prints `{seeded}` (edges or skills read) |
| | `--app APP` / `--skills` | string / switch | one required | | `app:<APP>` from every edge leaving that app's states (ok / fail counts, weight capped at 1,000), or `skill:<name>` from every skill's run counts |
| `body trail touch <body-dir> <session> <item>` | folder, session, item | | required | session: 1..64 of `A-Z a-z 0-9 . _ -`; item: `kind:rest`, kind in `symbol state task passage url file skill sound`, <= 1 KiB, no control characters | NXDB-58.11: links the item to the session's last 16 items (journaled; a new session starts a window); prints `{touched: true}` ([feature](../features/body-trails.md)). Codes: `bad_name`, `bad_ref`, `link_secret` (a `url:` item with a password, token, key or signature in it) |
| `body trail end <body-dir> <session>` | folder, session | | required | as above | Forgets the session's window (links stay); journaled only when the session was open (written and synced before the command exits; in a long-lived writer an end waits for the next record, NXDB-58.11c); prints `{ended: true or false}` |
| `body trail recall <body-dir> <item>` | folder, item | | required | as above | Read-only: `{associates: [{item, strength}], trails: [{name, title}]}`, strongest first |
| | `--kind KIND` | string | all | a reference kind | Only associates of that kind |
| | `--limit N` | int | 10 | 1..100 | Most associates returned |
| | `--at MOMENT` | time | now | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970 | What was linked at that moment (history replay), with strengths as of that moment |
| `body trail save <body-dir> <name> <title> <steps.json>` | folder, name, title, file | | required | name as a session name; title 1..256 printable bytes; file <= 1 MiB, a JSON array of 1..200 `{"item": ref, "note": text}` (`note` optional, <= 1 KiB, nothing else allowed) | Saves (or replaces) a named trail (journaled; one record <= 32 KiB); prints the trail. Codes: `bad_trail`, `too_many_trails` (10,000), `record_too_large`, `link_secret` |
| `body trail get <body-dir> <name>` | folder, name | | required | | Read-only: `{title, created_ms, steps}`; `unknown_trail` |
| `body trail forget <body-dir> <item>` | folder, item | | required | | Removes the item everywhere: links, trail steps (a trail left empty goes), session windows (journaled when it was anywhere); prints `{links_removed}` |
| `body wait observe <body-dir> <app> <edge-key> <settle-ms>` | folder, app, edge key, ms | | required | app 1..128 bytes, edge key 1..256 bytes, no control characters; ms an integer 1..10000 (else usage error, exit 2) | NXDB-58.30: records one measured settle time for the edge (journaled; the edge keeps its last 64); prints the new recommendation ([feature](../features/body-waits.md)). Codes: `bad_app`, `bad_edge`, `too_many_waits` (100,000 edges) |
| `body done register <body-dir> <spec.json>` | folder, file | | required | a JSON spec at most 1 MiB: `{"task_type": T, "rules": [...]}`, 1..32 rules (see [format](../files/nxdb-embodied.md)), unknown fields refused | NXDB-58.32: sets or replaces the rules of task type T (journaled); prints the spec ([feature](../features/body-done.md)). An operator command: no MCP tool does this. Codes: `bad_task_type`, `bad_criteria`, `too_many_criteria` (1,000 types) |
| `body done list <body-dir>` | folder | | required | | Read-only: every registered spec |
| `body journal pending\|status\|approve\|undo <body-dir> [<id>] --root DIR` | folder, id, root | | required | id an integer (saga for status / undo, step for approve); root the folder the MCP server's `--journal-root` names | NXDB-58.18: the person's side of the file journal ([feature](../features/body-saga-fs.md)). `approve` is the only way an irreversible step gets its approval (no MCP tool approves); `pending` lists requests; `undo` undoes a saga. Codes: `unknown_step`, `not_pending`, `unknown_saga`, `bad_root` |
| `body vault put <body-dir> <name> --value-file FILE --allow TARGET ... --key-dir DIR` | folder, name, file, targets, key folder | `--ask-first` off, `--max-per-day` 20 | required | value file a regular file (no link) of at most 4 KiB (one trailing newline dropped); targets `app:<id>`, `site:<host>` or `site:*.<domain>`, up to 32; max per day 1..1000 | NXDB-58.17: stores a field ([feature](../features/body-vault.md)). The value is read from a file, never the command line (CWE-214), and never printed. Codes: `bad_name`, `bad_value`, `bad_policy` (message names the accepted forms), `key_in_body`, `no_key` (the body already has fields and DIR holds no key). Only a first put into a body without fields creates a key (sealed on Windows; a new key folder is 0700). A clear key file that others can read, or that belongs to someone else, is refused with `key_not_private` |
| `body vault list\|forget <body-dir> [<name>] --key-dir DIR` | folder, name, key folder | | required | | `list`: names and policies only; `forget`: removes a field (`{forgotten: bool}`). Both need the existing key and never create one (`no_key`) |
| `body saga list\|record\|rollback <body-dir> ...` | folder | `--limit` 50 (list) / 20 (rollback) | required | `record` needs `--session`, `--kind`, `--target`, `--reversibility` (undoable, compensable, irreversible); `--comp-kind/--comp-target/--comp-payload` for a compensation | NXDB-58.18: the action saga ([feature](../features/body-saga.md)). `--approved-by-person` (record) is **the person's approval** of an irreversible step: use it only at your own terminal; the MCP tool refuses a model's approval. Codes: `needs_approval`, `missing_compensation`, `bad_session`, `saga_full` |
| `body advert <body-dir> --profile NAME --os OS --cap C ... --sandbox S ... [--app A ...] [--device KIND:CLASS ...] [--witness] [--ttl-s N \| --withdraw] --key-dir DIR` | folder, profile, words, key folder | 600 s, no apps, no witness offer | profile, os, cap, sandbox, key-dir | caps `desktop.app browser.page document.edit files.organise phone.app device.print device.camera.capture robot.move rehearsal.vm`; sandboxes `vm overlay container device_envelope`; os `windows macos linux android ios other`, optional `:label`; at most 16 apps and devices; ttl 60..28800 | NXDB-58.W2: prints this machine's signed advert for `POST /v1/bodies` ([feature](../features/embodied-network.md)); nothing is sent. Shares only classes and the words given. `--app` tells others which programs you have. `--withdraw` makes one that ends at once. Codes: `unknown_profile`, `bad_advert`, `bad_ttl`, key codes |
| `body witness sign <body-dir> <statement.json> --key-dir DIR` | folder, file, key folder | | required | `{task, receipt, criterion: {kind, url, value}, verdict}`, at most 1 MiB, unknown fields refused | NXDB-58.W5, on the witnessing machine: prints the signed verdict. It does not check the page itself: sign only what you checked. Codes: `bad_witness`, `bad_criterion`, key codes |
| `body witness attach <body-dir> <receipt-seq> <verdict.json>` | folder, number, file | | required | | Keeps a verified verdict with the receipt (writer lock) and prints all of that receipt. Codes: `bad_witness_signature`, `unknown_receipt`, `receipt_mismatch`, `not_independent`, `already_witnessed`, `witness_limit` (8) |
| `body witness list <body-dir> <receipt-seq>` | folder, number | | required | | Read-only: the verdicts of a receipt |
| `body pack key <body-dir> --key-dir DIR [--no-pq]` | folder, key folder | ML-DSA-65 key made too | required | key folder outside the body | NXDB-58.14: creates (first use) or loads this machine's pack keys (`embodb-signing.key`, `embodb-signing-mldsa65.pk8`, owner-only, the names nexus-embodb uses) and prints `{public_key, pq_key_id}` ([feature](../features/body-pack.md)). Codes: `key_in_body`, `key_not_private`, `bad_key`, `io` |
| `body pack export <body-dir> --key-dir DIR --app APP ... --out FILE [--labels] [--no-skills] [--no-atlas] [--no-pq]` | folder, keys, apps, new file | hybrid envelope, atlas + skills, no labels | required | 1..64 `--app`; `--out` must not exist (never overwritten; written 0600); `--out -` prints the pack to stdout instead (one JSON line; NXDB-58.15, used by the runtime's swarm share) | Signs a pack of what THIS body learned (peer data left out) in nexus-embodb's format. `--labels` shares the person's state labels (privacy: off by default). `--no-pq` writes Ed25519 only (for readers without ML-DSA-65, such as the Go gateway reader). Codes: `bad_app`, `nothing_to_pack`, `too_large` |
| `body pack verify <body-dir> --file PACK [--trust HEX ...] [--trust-file FILE] [--key-dir DIR]` | folder, pack, trusted keys | deny by default | required | trusted keys 64 hex, at most 1,000; trust file at most 256 KiB, one key a line, `#` comments | Read-only: signatures (both in a hybrid pack), publisher, head, Merkle root, every segment, v2 items; prints `{ok, publisher, post_quantum, format, apps, segments, v2}`. `--key-dir` also trusts this machine's own key. Env `NEXUS_REQUIRE_PQ=1` refuses Ed25519-only packs (`pq_required`). Codes: `untrusted_publisher`, `bad_pack`, consent codes |
| `body pack import <body-dir> --file PACK [--trust ...] [--trust-file FILE] [--key-dir DIR] [--only atlas,skills]` | as verify | all segments present | required | as verify | Verifies as above, then writes the atlas as peer data (`atlas_peer` records, counts capped at 3, local counts win) and skills as peer skills; prints the import report (`atlas` counts, `skills_added`, `skills_skipped`, `v2`). Takes the writer lock |
| `body done check <body-dir> <task-type> <proof.json>` | folder, type, file | | required | proof a JSON object at most 1 MiB | Read-only: `{task_type, passed, satisfied, missing}` (rule labels); nothing finished. Codes: `bad_task_type`, `unknown_task_type` |
| `body wait recommend <body-dir> <app> <edge-key>` | folder, app, edge key | | required | as above | Read-only: `{app, edge_key, wait_ms, p50_ms, p95_ms, sample_count}`: p95 of the kept times + 15 ms, 40..10,000 ms; 250 ms with no samples |
| | `--at MOMENT` | time | now | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970 | The wait the body would have recommended at that moment (history replay) |
| `body explain <body-dir> <task-id>` | folder, id | | required | a task id | NXDB-58.34: read-only "why did you do that?" for one task ([feature](../features/body-explain.md)): embodb's `explain_task` fields (task, parent title, children, competence advice, skills, summary; preferences / affordances / saga / receipts empty until those faculties are on the body) plus the task's journal `events`, its `done` rules and closing proof, `at`, `not_on_body`. Codes: `unknown_task`, `bad_app`, `history_trimmed` |
| | `--app APP` | string | none | `A-Z a-z 0-9 . _ : -`, 1..64 | Adds the `app:<APP>` competence advice and the app's skills (without it: every skill, no advice) |
| | `--at MOMENT` | time | now | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970 | The report as the body knew it then (history replay; competence assessed as of then) |
| `body history <body-dir>` | folder | path | required | | Read-only: the body as it was at a moment: `{at, status, checklist}` |
| | `--at MOMENT` | time | required | `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970, not before the last trim | The moment |
| `body fork <body-dir> <new-body-dir>` | two folders | paths | required | the new one absent or empty, not a link, outside the body | NXDB-87: writes a second body that holds the records up to the moment, with the kept undo bytes and file-journal payloads; the source does not change. Prints `{forked_to, at, copy: {records, seq, head, files_copied, files_missing}, status}`. **The copy holds everything the body held then** (task texts, file bytes for undo). Codes: `history_trimmed`, `fork_inside_source`; a copy that fails is removed again ([feature](../features/embodied-body.md)) |
| | `--at MOMENT` | time | required | as for `body history` | The moment |
| `body log <body-dir>` | folder | path | required | | Read-only: journal records `[{seq, t, h, op}]` (task text included; screen text never stored) |
| | `--from MOMENT` / `--to MOMENT` | time | all | | Time range |
| | `--limit N` | int | 100 | 1..100,000 | Records shown |
| `code index <root>` | folder | path | required | a directory (operator input) | NXDB-58.3: indexes every source file under the root (Rust, Python, JS/TS, Go; links never followed; `target`, `node_modules`, `dist`, `build`, `__pycache__`, `venv`, `vendor` and dot folders skipped; file <= 2 MiB, <= 50,000 files, depth <= 32, <= 200,000 refs); prints `{files, symbols, refs, skipped}` ([feature](../features/code-graph.md), [format](../files/nxdb-embodied.md#code-index-nxdb-codegraph-v2-nxdb-583b-written-now)) |
| | `--index FILE` | path | none (memory only) | a regular file, not a link; owner-only | Keeps the index as a verified partition plus `FILE.log`, so later commands answer without re-scanning; an index of another root, or one whose manifest does not verify, is ignored and rebuilt by the next `index`. NXDB-58.3b: written as `nxdb-codegraph-v2` keyed blocks and read lazily (a query opens in well under a millisecond and checks only the blocks it reads; a block that does not match its hash answers `index_damaged`: run `index` again); a v1 index still opens. NXDB-58.3c: `replace`, `undo` and a changed file keep it lazy (no whole decode); past 512 KiB the log is folded into `FILE.delta` (the changed files; removed when a new base is written); a link at `FILE.delta`, `FILE.log` or `FILE.next` is refused. NXDB-58.3d: a new base due after many changed files is built in the background into `FILE.next`; a command that starts one prints its answer, then waits for the build before it exits |
| `code outline <root> <path>` | folder, path | | required | relative, no `..` / `:` / drive / link, under the root | Read-only: symbols of one file in order, each `{handle, path, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256}` |
| `code find <root> <name>` | folder, name | | required | 1..=256 bytes, no NUL (else `bad_name`) | Read-only: definitions named `name` (exact) |
| | `--limit N` | int | 50 | 1..500 | Results |
| `code refs <root> <name>` | folder, name | | required | 1..=256 bytes, no NUL (else `bad_name`) | Read-only: `[[path, line]]` where the name is used (comments and strings blanked first) |
| | `--limit N` | int | 200 | 1..2000 | Results |
| `code callers <root> <name>` | folder, name | | required | 1..=256 bytes, no NUL (else `bad_name`) | Read-only: each use with the symbol it sits in: `{path, line, in_symbol, in_kind, in_handle, text}` (text trimmed to 160 characters, control characters dropped; file content, not instructions) |
| | `--limit N` | int | 200 | 1..2000 | Results |
| `code read <root> <handle>` | folder, handle | | required | a handle from `outline` / `find` | Reads just that symbol from disk now: `{symbol, text}` (a changed file is re-indexed first; a handle that is gone answers `unknown_symbol`) |
| `code replace <root> <handle>` | folder, handle | | required | | Replaces just that symbol: the whole file is re-read, the symbol's SHA-256 must equal `--sha` (else `changed_since`), the file is written atomically (exclusive random temp name, sync, rename, permissions kept), the bytes before are kept for undo, and the edit is journaled in the body (if that fails the file is put back); prints `{edit, path, symbol}` |
| | `--sha SHA256` | 64 hex | required | the `sha256` the agent read | Optimistic precondition (CWE-367) |
| | `--text-file FILE` | path | required | UTF-8, at most 1 MiB | New symbol text |
| | `--body BODY-DIR` | path | required | a body folder (`body init`) | The edit journal; taken with its writer lock |
| `code undo <root> <edit-id>` | folder, int | | required | an edit of this root | Puts the file back as it was before the edit, only if the file is exactly what the edit wrote (else `changed_since`) and the kept bytes match the journal (else `undo_damaged`; dropped under the 64 MiB budget: `undo_expired`); journals `code_undo`; prints the path. Needs `--body` |
| `code edits <body-dir>` | folder | path | required | | Read-only: journaled edits, newest first: `[[id, {root, path, handle, before_sha, after_sha, before_len, at_ms, undone}]]` (root = salted hash, never the path) |
| | `--limit N` | int | 100 | 1..10,000 | Edits shown |
| `code bench <root>` | folder | path | required | | Read-only: bytes an agent reads symbol by symbol vs whole files (the EMB-3 measure); with a v2 `--index` it decodes the whole index first |
| `db init <new-db-dir>` | folder | path | required | absent or empty folder, not a link | NXDB-59: creates a database folder with `catalogs/` and the genesis catalog (generation 0, no members); prints `{database, generation, catalog_root, genesis_root, members, files, bytes, seconds}` ([feature](../features/database-catalog.md), [format](../files/nxdb-catalog.md)) |
| | `--name NAME` | string | required | 1..64 of `[A-Za-z0-9._-]`, not starting with `.` | Database name, kept in every generation |
| `db commit <db-dir>` | folder | path | required | a database from `db init` | Writes the next generation: every member captured under its store's edit lock (a body folder, kind `embodied`, under its writer lock after a full `body verify`; a torn journal tail is refused) (each partition read and checked, other files hashed); links, unfinished writes (`.next`, temp files), files that do not verify and overlapping members are refused; prints the same report as `init` |
| | `--add NAME=PATH` | string, repeatable | none | NAME 1..32 of `[a-z0-9_-]`; PATH relative, 1..4 parts of `[A-Za-z0-9._-]`, an `nxdb-store-v1` folder inside the database | Adds a member (at most 4,096 `--add` / `--remove` in all) |
| | `--remove NAME` | string, repeatable | none | an existing member | Drops a member from the new generation (its files are not touched) |
| `db verify <db-dir>` | folder | path | required | | Read-only: compares today's files with a generation; prints `{database, generation, catalog_root, genesis_root, full, ok, members[{name, files, missing, changed, unlisted, missing_paths, changed_paths, unlisted_paths}], not_checked, seconds}` (100 paths per list); exit 1 when anything differs. `not_checked` says in words which contents the quick check did not read; it is left out with `--full`. The chain of generations is checked by `db log`, and who made the database by `verify <db-dir>/catalog.nxdbp --sig FILE --trust HEX`. An unknown option or a second path is refused (exit 2), so a mistyped `--full` never becomes the quick check |
| | `--generation N` | int | current | an existing generation | Check against an older generation |
| | `--full` | switch | off | | Also read every chunk of every partition (default: manifests, sizes, other files' SHA-256) |
| `db log <db-dir>` | folder | path | required | | Read-only: walks `catalogs/` from genesis and checks the chain; prints `{database, generations, chain_ok, first_bad_generation, genesis_root, current_root, current_is_latest, tail[{generation, root, created_unix_ms, members, files}]}`; exit 1 when the chain breaks or `catalog.nxdbp` is not the newest generation |
| | `--last N` | int | 20 | 0..100,000 | Entries shown in `tail` |
| `db show <db-dir>` | folder | path | required | | Read-only: a generation's members (`name, kind, path, router_root, files, bytes`) and roots |
| | `--generation N` | int | current | | Which generation |
| | `--files` | switch | off | | Also print every member's file list (`file_list`) |
| `mcp` | | | | | MCP server over stdio for agents ([feature](../features/mcp-server.md)): store tools, read-only unless `--allow-store-write` is given, plus the embodied body tools when `--body` / `--code-root` are given (write tools only with `--allow-write`); runs until stdin closes |
| | `--store NAME=DIR` | string, repeatable | none | NAME 1..32 of `a-z 0-9 _ -`; DIR an `nxdb-store-v1` folder; at most 64 | Stores the agent can search; each opened (chunk-verified) before the first message |
| | `--partitions DIR` | path | none | existing folder | Folder that `nxdb_partition_ls` / `nxdb_partition_verify` may read; without it those tools answer `no_partition_folder` |
| | `--trust HEX` | string, repeatable | none | 64 lowercase hex | Public key trusted for `signature_file` checks |
| | `--trust-file F` | path | none | [trust file](../files/nxdb-partition-signature.md) | More trusted keys; with no keys at all, signature checks are refused |
| | `--guards F` | path | none | [guards file](../files/guards-json.md) | Extra guards listed by `nxdb_guards_list`; cannot unlock `child-safety` |
| | `--sketch-ram-mb N` | int | 1024 | 0..1,048,576 | Sketch RAM cap per store, as for `store query` |
| | `--sliced MODE` | word | auto | auto, one-shot, off, ram, disk | Sliced sketch use per store, as for `store query`; `nxdb_store_list` reports it as `sliced_sketch` |
| | `--cache-mb N` | int | 0 (off) | 0..1,048,576 | Shared partition cache per store for the whole session (NXDB-18): repeated `nxdb_store_query` calls reuse verified, parsed partitions. RAM use is up to N MiB per `--store` |
| | `--allow-store-write` | switch | off | | NXDB-52: list and allow the store write tools (`nxdb_teach`, `nxdb_forget`, `nxdb_research_remember`, `nxdb_import`). **Dangerous for an untrusted client**: an agent can change the stores; give only the stores it should change |
| | `--max-writes N` | int | 1000 | 1..100,000 | Writes allowed per session; needs `--allow-store-write` |
| | `--body BODY-DIR` | path | none | a body folder (`body init`) | NXDB-58.4: adds the atlas and task tools (embodb names); read-only and reopened on change unless `--allow-write` |
| | `--code-root DIR` | path | none | a directory | NXDB-58.4: adds the code tools; the root is indexed at start |
| | `--code-index FILE` | path | memory | a regular file, not a link; needs `--code-root` | Keeps the code index on disk (as `code --index`) |
| | `--stores LIST` | comma list | none | `all` or names from saga, prospective, affordance, rehearsal, preferences, receipts, effector, world, curiosity, vocal, body_schema, turn_taking, voice, gaps; needs `--body` | NXDB-58.4b: adds those stores' tools (embodb's, and NXDB-67's gap tools under `gaps`) ([feature](../features/mcp-server.md#store-tools-nxdb-584b-2026-12-19)); an unknown name is an error (exit 1) |
| | `--vault-key-dir DIR` | path | none | a folder outside the body (`key_in_body` otherwise); needs `--body` | Adds `vault_list` / `vault_check` (names and policies only). Creates `nxdb-vault.key` (32 bytes, owner-only) only for a body that has no vault fields yet; for a body with fields the folder must hold that body's key, else the server does not start (`no_key`). Keep the key off shared folders and backups that travel with the body |
| | `--journal-root DIR` | path | none | a folder; needs `--body` | Adds `journal_status`, and with `--allow-write` the journal_* action and undo tools. **Dangerous**: an agent can change files under DIR (every change journaled and undoable; irreversible steps need `body journal approve`). Give the narrowest folder |
| | `--doctwin-root DIR` | path | none | a folder; needs `--body` | Adds `doctwin_outline` / `doctwin_read`, and with `--allow-write` `doctwin_replace` / `doctwin_undo` (they rewrite parts of documents under DIR; hash preconditions, undoable) |
| | `--pack-inbox DIR` | path | none | an existing folder; needs `--body` and `--allow-write` | NXDB-58.15: turns on ONE non-tool JSON-RPC method, `nxdb/pack_import` `{file: "<64 lower-hex>.pack", trusted: [hex64], require_pq?: bool}` (unknown keys refused) -> `{report}` or `{error: code}`, for the runtime that spawned the server (swarm pack share, EMB-15). `NEXUS_REQUIRE_PQ=1` in the server's environment refuses packs without a post-quantum signature whatever the request says; `require_pq: true` asks for the same for one request, and `false` cannot switch the setting off. Never listed as a tool, so a model cannot call it; the file is a bare name inside DIR (no path); every import and refusal leaves one JSON audit line on stderr |
| | `--allow-write` | switch | off | | **Write tools**: `atlas_observe/record/label`, `task_add/start/finish`, and with `--body` + `--code-root` `code_replace/undo` (they overwrite source files under the root; every edit journaled, undoable). Holds the body's writer lock until exit. Leave off for agents that only need to read |
| `serve <store-dir>` | folder | path | required | an `nxdb-store-v1` folder | NXDB-64 / 64b: NXDB's own JSON API for many clients over HTTPS (TLS 1.3 only), plain HTTP only on a loopback address ([feature](../features/network-server.md)). Token from `NXDB_SERVE_TOKEN` (role admin, 120 requests per minute); optional `NXDB_SERVE_READER_TOKEN` (role reader, 600 per minute, must differ). Each token needs at least 16 characters on an address that other machines can reach (exit 2 otherwise); on a loopback address a shorter one gives a warning on stderr. Make one with `openssl rand -hex 32`. Runs until stopped; exit 1 on a refused bind, bad certificate or key, or plain HTTP off loopback |
| | `--addr HOST:PORT` | socket address | 127.0.0.1:8787 | | Listen address. A non-loopback address needs `--tls-cert` and `--tls-key` |
| | `--tls-cert FILE` | path | none | PEM certificate chain | Server certificate (with `--tls-key`; both or neither) |
| | `--tls-key FILE` | path | none | PEM key: PKCS#8, PKCS#1 or SEC1 | Private key; keep it readable by the server's user only, never in git or a shared folder. The server warns on stderr when every user of the machine can read it (it still starts) |
| | `--max-conns N` | int | 64 | 1..4096 | Connections handled at once; more get `503` (plain) or are dropped (TLS) |
| | `--token TOK` | string | none | non-empty | **Avoid**: visible to other local users in the process list (CWE-214); use `NXDB_SERVE_TOKEN` |
| | `--packs` | switch | off | | NXDB-58.40: turns on the pack commons ([feature](../features/network-server.md#pack-commons-nxdb-5840)): `GET /v1/packs`, `GET /v1/packs/<sha256>` (any token), `POST /v1/packs` (admin token; one signed body pack, at most 4 MiB, verified before it is kept). `NEXUS_REQUIRE_PQ=1` refuses Ed25519-only packs |
| | `--embodied` | switch | off | | NXDB-58.W2 / W13: turns on `/v1/bodies` (any token may post its own signed advert) and `/v1/reputation` (admin reports), kept under `<store>/embodied/` ([feature](../features/embodied-network.md)). `--packs` alone turns on `/v1/pack-consensus` |
| | `--warn-k K` | int | 5 | 3..1000 | NXDB-58.40: distinct voters a `GET /v1/pack-warnings` entry and distinct publishers a `GET /v1/pack-consensus` entry needs (k-anonymity). Lower is noisier and says more about each voter. Needs `--packs` or `--embodied` |
| | `--receipt-log-key HEX` | 64 lowercase hex | none | the P2P-AI-Private master's receipt-log public key | EMB-46: turns on `GET/POST /v1/receipt-heads` (witness of the master's signed tree heads, RFC 6962 consistency checked). A public key, not a secret |
| | `--revocations-key HEX` | 64 lowercase hex | none | the master's revocation-list public key | EMB-47: turns on `GET/POST /v1/revocations` (mirror of master-signed lists, newer only) |
| | `--tenants FILE` | path | none | a valid [tenants file](../files/nxdb-serve-tenants.md) | Audit 2026-12-19 multi-tenant: each tenant token reaches only its own store folder (query, focal context, chat, partitions), with its own requests per minute, bytes per hour, requests in flight and audit log; server-wide routes answer 403 to tenant tokens. The server refuses to start on any file error (exit 2) |
| `serve-tenants digest` | | | | one token on stdin (at most 4 KiB, newline trimmed) | Prints the token's SHA-256 (64 lowercase hex) for a tenants file. Reads stdin, never argv, so the token is not in the process list (CWE-214). Empty token: exit 2. A token under 16 characters gives a warning on stderr; the digest is printed all the same |
| `serve-tenants check <tenants.json> <store-dir>` | | paths | required | | Validates a tenants file exactly as `serve --tenants` will (also against `NXDB_SERVE_TOKEN` / `NXDB_SERVE_READER_TOKEN` when set); prints `{ok, tenants: [{name, root, tokens (count), max_rpm, max_bytes_per_hour, max_inflight}]}` without digests. Exit 1 with a fixed message on any error |
| `serve-audit verify <audit.jsonl>` | | path | required | a serve audit log (read-only, at most 1 GiB, lines at most 128 KiB; nxdb writes at most 16 KiB) | Walks the hash chain of a `nxdb serve` audit log and prints `{lines, legacy, head, broken_at, reason}`. `head` is the SHA-256 of the last line: record it off-host to detect a cut-off end later. Exit 0 when unbroken, 1 with `audit chain broken at line N` otherwise (NIST AU-9 / AU-10) |
| `topic-guard define <guards.json> <topic-id> <kw1,kw2,...>` | `--disabled` | flag | off (enabled) | topic id `[A-Za-z0-9_-]{1,64}` | Defines or replaces a word-list topic guard (UMB C.3). Keywords match whole words after case and punctuation folding. Prints `{topic_id, enabled, words, total_guards}` (`words` = how many words the topic has now). The change is first appended to the hash-chained `<guards.json>.audit.jsonl`, with the number of words and the SHA-256 of the list before and after it (never the words); if that fails nothing is saved. `child-safety` / `child_safety` is the one locked topic (owner D10): it cannot be defined `--disabled` or without words (`guard_locked`), and `define` only adds words to it (a `note` says how many earlier ones were kept). Every other topic is replaced as a whole and stays switchable. A word after the list, or an option it does not know, is refused (exit 2): put a list with spaces in quotes. While a change runs, the program holds `<guards.json>.lock`, so two changes at the same time both count (it waits up to 5 seconds; the empty lock file stays). A guards file over 4 MiB is refused before it is written, because it could not be read again |
| `topic-guard toggle <guards.json> <topic-id>` | `--enable` / `--disable` | flag | required, one of them | | Switches a topic guard; logged first exactly as `define`. Disabling child safety is refused (`guard_locked`), and the refused attempt is logged too. Warns on stderr, as `define`, `eval` and `list` do, when the locked topic in the file has no words. A file that does not exist is an error |
| | `--for-hours N` | integer | none (until re-enabled) | 1..720, only with `--disable` | The guard turns itself back on after N hours (`disabled_until_ms`), so a switch-off cannot be forgotten (NIST AC-2(3)-style expiry) |
| `topic-guard eval <guards.json> <query>` | | | | | Prints `{blocked, matched_topic}`. Warns on stderr when the locked child-safety topic in the file has no words. The query is one argument: only the first word counts without quotes. A word list is easy to word around and is not a classifier: use `guards.rs` detectors for real policy |
| `topic-guard list <guards.json>` | | | | | Prints every guard with `enabled`, `keywords` and any `disabled_until_ms`. Warns as `eval` does. `nxdb serve-audit verify <guards.json>.audit.jsonl` checks the change log. To take a wrong word out of the locked topic (for example one that blocks ordinary adult content), edit the guards file by hand: the program itself never removes one. The change log holds no words, but someone who guesses a list can confirm it by its SHA-256: share the log only with people who may see the list |
| `catdb-bridge export <store-dir> <out.json>` | `--max-snippet N` | integer | 4096 | 64..65536 bytes | NXDB-20: writes a `.dbrt`/catdb bridge manifest over a store's chunk-verified partitions. `manifest_sha256` in it is an unkeyed digest (corruption check only) |
| `catdb-bridge query <manifest.json>` | `--prefix CAT`, `--keyword KW` | text | empty (all) | | Prints the bridge entries under a category prefix that contain the keyword |
| | `--store DIR` | path | none | the store the manifest was exported from | Before answering, checks every entry against that store: the partition root must exist and verify, the document key must be there, and the snippet must be a prefix of its text. Use it for any manifest you did not write yourself (CWE-345); without it only the unkeyed digest is checked |
| `tools route <tools.json>` | `--request TEXT`, `--mode`, `--called a,b`, `--max-tools N` | path, text, enum, names, int | mode `recall` (was `lean` before 2026-12-20, PC-NXDB-43-1b), max-tools 64 (0 = no cap) | `lean`, `recall`, `all`; file at most 16 MiB, OpenAI `tools[]` array | NXDB-43 tool router for one request: prints `{names, all_kept, kept_called, capped, top_score, tools_total, prompt_bytes_all, prompt_bytes_selected}`. Over `--max-tools` (default 64 = the NEXUS runtime's tool-definition limit) called tools are kept first, then the best-scored ones (`capped: true`). Read-only, never runs a tool; an unclear request keeps every tool (fail open). Used by nexus-engine `tool_loop_bench.py --route` (PC-NXDB-43-1) |
| `replica catalog <dir>` | `--gen N` | folder, int | gen 1 | | NXDB-65: prints the primary's catalog (partition name -> Merkle root) for a replica |
| `replica sync <primary> <replica>` | | folders | | | NXDB-65: copies changed partitions, verifies each root, then switches the replica catalog atomically |
| `replica pull-packs <store_dir>` | `--from HOST:PORT`, `--tls-ca FILE`, `--server-name NAME`, `--revocations-key HEX` | address, path, name, 64 hex | | token from `NXDB_PULL_TOKEN` (reader token is enough; never a flag, CWE-214); plain HTTP only to a loopback primary | NXDB-65 for the pack commons: copies every pack a `nxdb serve --packs` primary lists; each is re-hashed and fully verified here (`NEXUS_REQUIRE_PQ` honoured), so the primary is not trusted. With `--revocations-key` also mirrors its newer master-signed revocation list. A list dated more than 2 minutes ahead of this machine's clock is refused (`list_from_future`, exit 1; the packs of that run stay copied). Prints `{listed, added, already, refused[, revocations]}` |

**Commands with a page of their own:** `branch` ([nxdb-branch.md](nxdb-branch.md)), `snapshot`
([nxdb-snapshot.md](nxdb-snapshot.md)), `lessons` ([nxdb-lessons.md](nxdb-lessons.md)), `notebook`
([nxdb-notebook.md](nxdb-notebook.md)), `roles` ([nxdb-roles.md](nxdb-roles.md)), `store tiers` and `tiers verify-seals`
([nxdb-store-tiers.md](nxdb-store-tiers.md)).

### More commands

| Command | Arguments / flags | Allowed values and defaults | What it does |
|---|---|---|---|
| `convert detect <file-or-folder>` | | | Read-only: names the model format from the first bytes of the file ([feature](../features/convert.md)). Nothing in the file is run |
| `convert import <model-file> <new.nxdbp>` | `--wear-ledger FILE` | output must not exist | Writes any supported model file into one partition, so that the original can be rebuilt byte for byte |
| `convert export <part.nxdbp> <new-model-file>` | `--wear-ledger FILE` | output must not exist | Rebuilds the original file from such a partition |
| `convert tensor <part.nxdbp> <tensor-name>` | | one table per call, at most 256 MiB | Writes the raw bytes of one table to stdout |
| `lineage kinship <dir-a> <dir-b>` | | | Read-only: are the two models fine-tunes of one parent? Prints `compatible` and the smallest cosine of their tables; a merge of others is refused ([feature](../features/lineage.md)) |
| `lineage merge <new-dir>` | `--source DIR --weight W` (2 to 8 times), `--soft-metadata`, `--recipe-only`, caps | caps: `--max-parameters N`, `--max-storage-bytes N`, `--min-free-bytes N` (10 GiB) | Writes a new model folder as the weighted mix of model folders and records the sources ([feature](../features/lineage.md)). `--recipe-only` writes the recipe (a few KiB) in place of the model |
| `lineage materialize <recipe-dir> <new-dir>` | `--source DIR ...`, caps | caps as above | Builds the model that a recipe names; refused when the result is not the recorded one |
| `lineage grow <new-dir>` | `--source DIR ...`, `--seg SOURCE:FROM:TO ...`, caps | caps as above | Stacks layers of the sources into a new model folder |
| `lineage export <dir> <new.gguf>` / `lineage show <dir>` | `--source DIR ...` | | Writes the result as GGUF / prints where each part came from, the kept benchmark results and their comparison |
| `lineage evidence <dir>` | `--file LINES` (or `-`), `--subject output` or `source:N` | up to 4,096 bytes a line, nothing kept unless every line is taken | NXDB-73: keeps the results that `nexus-bench evidence` printed with the model, and compares only those of the same benchmark, version and settings |
| `nxm pack <uuid> <new.nxm> <id=folder> ...` | | output must not exist | Packs model folders into one `.nxm` file ([feature](../features/nxm-interop-and-bundles.md)) |
| `nxm verify <file.nxm>` / `nxm unpack <file.nxm> <id> <new-folder>` | | | Checks the file / writes one part back to a folder |
| `store stats <store-dir>` | | | Read-only: counts of a store |
| `store passages <store-dir>` | `--topic TOPIC`, `--limit N`, `--offset N` | limit 1..200, offset 0..1,000,000 | Read-only: lists stored passages |
| `sweep-slices <store-dir> <question \| ->` | `--max-docs N`, `--max-bytes N` | 2000 (at most 100,000); 8 MiB (at most 64 MiB) | Read-only: hands out the texts of a store piece by piece, the most likely ones first ([feature](../features/sweep-slices.md)) |
| `engram put <store.nxengm> <key> <text \| @file>` | | key hex or whole number; text or file up to 16 MiB | Keeps a text under a number; the file is written new |
| `engram get <store.nxengm> <key>` / `engram inspect <store.nxengm>` | | | Reads one text / prints what the file holds |
| `bandwidth-plan <required-gb>` | `--devices devices.json` | without the file: a built-in example computer | A sum on paper: how much of a model to put on which device. Writes nothing |

**Security implications:** `probe` with large caps reads a lot from one drive; keep the defaults on drives in use and
on HDDs. Partition and GGUF inputs are treated as untrusted (caps, layout checks, every chunk verified); a matching
root alone does not prove who made a partition: use `sign` and `verify --sig` with keys you trust (no `--sig` means
no origin check). The key folder holds a private key: keep it on your own machine, never in a shared folder or git. `gguf import` of a large model writes a
second copy of it: check free space first (`nxdb detect`). No write subcommand overwrites an existing file. No flag disables a guard check; the locked `child-safety` guard cannot be removed by any input. `mcp` exposes only what its flags name: every
store tool is read-only, file names are confined to `--partitions` (symlinks that lead out are refused), body write
tools exist only with `--allow-write` (code edits confined to `--code-root` and journaled in `--body`), store tools only for the stores named (`--stores`, `--vault-key-dir`, `--journal-root`, `--doctwin-root`; no tool returns a vault value or approves an irreversible step), and refusals
are logged to stderr as JSON lines without arguments. Do not point `--partitions` at a folder holding keys or secrets. `probe-write` writes
up to 65 MiB to the drive (wear) and refuses any existing path, so it can never overwrite or follow a symlink; run
it only on drives you mean to measure. `--wear-ledger` without `--enforce-wear` only warns; background writers
(caches, later rows) always enforce. `--cache-mb` uses up to that much RAM per store (per `--store` for `mcp`); the
cache holds only chunk-verified data and never writes to disk.

**Environment variables:** `NXDB_SERVE_TOKEN`, `NXDB_SERVE_READER_TOKEN` (`serve`, `serve-tenants check`),
`NXDB_SNAPSHOT_TOKEN` (`snapshot pull`, `snapshot query`), `NXDB_PULL_TOKEN` (`replica pull-packs`): tokens, so that they do
not stand on the command line. `NEXUS_REQUIRE_PQ` (`body pack verify`, `body pack import`, `serve`, `replica pull-packs`):
refuse packs with only the Ed25519 signature. `NEXUS_DOCCONV_BIN` (`store import`): full path of the document converter.
`CREDENTIALS_DIRECTORY` (`body vault`, `mcp --vault-key-dir`): set by systemd, looked at first for the vault key.
`SystemRoot` (`store import` on Windows): handed on to the converter. **Exit codes:** 0 ok; 1 runtime error (bad file, invalid input, probe I/O error);
2 usage error. **Output:** pretty JSON on stdout; one-line `nxdb: ...` errors on stderr.

## Examples

```sh
# embodied body (NXDB-58): screen map + task list in one journal
nxdb body init ~/agent-body && nxdb body observe ~/agent-body --app editor --tree home.json
nxdb body task add ~/agent-body "Ship it" && nxdb body verify ~/agent-body
# skills (NXDB-58.5): a proven route becomes a named skill; exports move to and from nexus-embodb
nxdb body skill compile ~/agent-body save_form --from HOME_ID --goal SAVED_ID --min-successes 3
nxdb body skill export ~/agent-body save_form > save_form.json
nxdb body skill import ~/other-body save_form.json --peer
# competence (NXDB-58.10): how reliably has the agent done this before?
nxdb body competence record ~/agent-body tool:cargo --ok && nxdb body competence assess ~/agent-body tool:cargo
# trails (NXDB-58.11): what else was in play when the agent last worked on this?
nxdb body trail touch ~/agent-body work symbol:src/parse.rs:parse_header
nxdb body trail touch ~/agent-body work file:docs/format.md
nxdb body trail recall ~/agent-body file:docs/format.md --kind symbol --limit 5
# learned waits (NXDB-58.30): how long to wait after this click before reading the screen?
nxdb body wait observe ~/agent-body mail click:button:Send 230 && nxdb body wait recommend ~/agent-body mail click:button:Send
# done criteria (NXDB-58.32): a patch step is done only when the command exited 0
spec=$(mktemp) && echo '{"task_type":"patch-file","rules":[{"kind":"command_exit_zero"}]}' > "$spec"
nxdb body done register ~/agent-body "$spec"
nxdb body task add ~/agent-body "Update config" --done-type patch-file      # then task start ... prints the token
proof=$(mktemp) && echo '{"exit_code":0}' > "$proof"
nxdb body task finish ~/agent-body 1 --token "$TOKEN" --ok --proof "$proof"
# explain (NXDB-58.34): why was task 1 done, and with what proof? also as of a past moment
nxdb body explain ~/agent-body 1 --app mail && nxdb body explain ~/agent-body 1 --at 2026-12-13T09:00:00Z
# code graph (NXDB-58.3): index, read one symbol, replace it (journaled in the body), undo
nxdb code index ~/proj --index ~/proj-code.nxdbp
nxdb code find ~/proj parse_config --index ~/proj-code.nxdbp
nxdb code read ~/proj 'src/config.rs:parse_config' --index ~/proj-code.nxdbp
nxdb code replace ~/proj 'src/config.rs:parse_config' --sha <sha256 from read> --text-file new.rs \
  --body ~/agent-body --index ~/proj-code.nxdbp
nxdb code undo ~/proj 1 --body ~/agent-body --index ~/proj-code.nxdbp
# basic
nxdb detect /home/user/models
# common: measure a drive gently, then plan
nxdb probe /data/big.bin --max-mb 128 --max-reads 256 --max-secs 5
nxdb plan examples/placement-sample.json
# advanced: physics bound with a measured expert hit rate and a 32k-token budget
nxdb bound --model deepseek-v3 --machine desktop-5900x --hit 0.9 --tokens 32768
# four concurrent agents sharing one TwIL-8B on the laptop preset: compute-bound, aggregate 8.5 tok/s
nxdb bound --model twil-8b --machine low-end-laptop --tokens-per-pass 4
nxdb bound --model twil-8b --machine gpu-24gb --bpp 2.0
nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json
# NXDB-9c: switchable guards read a Qwen3Guard verdict made by nexus-runtime guard (nexus-engine)
nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json --verdict verdict.jsonl
# partitions: pack two files, check them, read 64 bytes
nxdb pack notes.nxdbp --seg table docs/readme README.md --seg extent blob/a data.bin
nxdb verify notes.nxdbp
nxdb cat notes.nxdbp blob/a --offset 4096 --len 64 --out first64.bin
# signatures: publisher signs, reader checks with the publisher's public key
nxdb key ~/.config/nxdb/keys
nxdb sign notes.nxdbp --key-dir ~/.config/nxdb/keys --label "owner-pc"
nxdb verify notes.nxdbp --sig notes.nxdbp.sig --trust-file trusted-publishers.txt
# GGUF through NXDB and back, byte-identical
nxdb gguf info model.gguf
nxdb gguf import model.gguf model.nxdbp
nxdb gguf export model.nxdbp model-copy.gguf
# score decision primitives measured by the runtime
nexus-runtime decide model.gguf --items arc-easy.jsonl --compare-generate 8 > out.jsonl
nxdb decide-eval out.jsonl
# NXDB-6: a prompt-ready context for a question, and the benchmark
nxdb compose STORE "Which river flows through the Rio Grande Valley?" --budget 256 --render
printf %s "Who is Edwin Towler?" | nxdb compose STORE - --chat --budget 1024   # what nexus-runtime runs per chat turn
nxdb compose-bench --store STORE --dir DATA --queries 200
# NXDB-7: measure the escalation policy, store temperatures, apply it
nxdb escalate eval arc.decide.jsonl boolq.decide.jsonl
nxdb escalate fit arc.decide.jsonl --model qwen2.5-0.5b --temps temps.json
nxdb escalate decide new.decide.jsonl --model qwen2.5-0.5b --temps temps.json --threshold 0.8
# router benchmark on the prepared DBpedia store (about 1 minute, 4 cores)
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s200
nxdb route-bench --dir ~/rb-data/s200
nxdb route-bench --dir ~/rb-data/s200 --sketch-bits 10 > bench-10bits.json
# routed store on partition files: build, ask, measure, check parity
nxdb store build ~/rb-data/s200/corpus.jsonl ~/stores/dbpedia
nxdb store query ~/stores/dbpedia "running of the Kentucky Derby. The race took place on" --limit 3
nxdb store batch ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl
nxdb route-bench --dir ~/rb-data/s200 --store ~/stores/dbpedia
# temperature-scaled top-p vs flat top-k at equal reads (NXDB-27b; about 3 minutes)
nxdb route-calib --dir ~/rb-data/s200 --store ~/stores/dbpedia > route-calib.json
# wear budget: see the drive's budget, set the datasheet rating, charge an import, measure writes
nxdb wear status "$HOME/.local/state/nxdb/wear.json" /data
nxdb wear set "$HOME/.local/state/nxdb/wear.json" /data --endurance-tb 1200 --over-years 5
nxdb gguf import model.gguf /data/model.nxdbp --wear-ledger "$HOME/.local/state/nxdb/wear.json" --enforce-wear
nxdb probe-write /data/nxdb-probe.tmp --max-mib 64 --appends 256
# MCP server for agents (read-only without --allow-store-write and --allow-write), with signature checks against a trust file
nxdb mcp --store dbpedia="$HOME/stores/dbpedia" --partitions "$HOME/stores/dbpedia" --trust-file "$HOME/.config/nxdb/trusted-keys.txt"
# shared partition cache (NXDB-18): a batch with a warm cache, 4 agents with and without it, a cached MCP session
nxdb store batch ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl --cache-mb 256
nxdb store concurrency ~/stores/dbpedia ~/rb-data/s200/queries-topical-eval.jsonl --threads 4 --per-thread 30 --read-topics
nxdb store concurrency ~/stores/dbpedia ~/rb-data/s200/queries-topical-eval.jsonl --threads 4 --per-thread 30 --read-topics --cache-mb 1024
nxdb mcp --store dbpedia="$HOME/stores/dbpedia" --cache-mb 512
# embodied body tools for a coding agent (NXDB-58.4): plan, tasks, symbol edits journaled in the body
nxdb mcp --body ~/agent-body --code-root ~/proj --code-index ~/proj-code.nxdbp --allow-write
nxdb mcp --body ~/agent-body --stores all --vault-key-dir ~/.nxdb-keys --journal-root ~/proj/out --allow-write
nxdb body journal pending ~/agent-body --root ~/proj/out && nxdb body journal approve ~/agent-body 7 --root ~/proj/out
# sliced sketch (NXDB-5c): build once, check parity, then lookups keep the sketch path even with no sketch RAM
nxdb store slice ~/stores/dbpedia
nxdb store slice-check ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl
# NXDB-35: teach and forget one document, fold edits, benchmark on a copy
nxdb store index-ids ~/stores/dbpedia   # once, for stores built before NXDB-35
echo "Tomichi Creek joins the Gunnison River." | nxdb store teach ~/stores/dbpedia --leaf Place/Stream/River --file - --id 900000001
nxdb store forget ~/stores/dbpedia 900000001
# NXDB-38: research cache and document import
nxdb store research-lookup ~/stores/dbpedia 'https://example.org/launch?utm_source=feed'
nxdb store research-remember ~/stores/dbpedia https://example.org/launch --leaf web/news --title 'Launch news' --file page.txt --ttl-days 30
NEXUS_DOCCONV_BIN=/opt/nexus/bin/nexus-docconv nxdb store import ~/stores/dbpedia report.docx --leaf docs/finance
nxdb store log ~/stores/dbpedia --last 5
nxdb store compact ~/stores/dbpedia
cp -r ~/stores/dbpedia /tmp/copy && nxdb store edit-bench /tmp/copy ~/rb-data/s200/corpus.jsonl --n 200
nxdb store batch ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl --sketch-ram-mb 0
# NXDB-59: a database of several stores under one catalog, then check it
nxdb db init ~/dbs/main --name main && mkdir -p ~/dbs/main/stores && nxdb store build corpus.jsonl ~/dbs/main/stores/wiki
nxdb db commit ~/dbs/main --add wiki=stores/wiki && nxdb db verify ~/dbs/main --full && nxdb db log ~/dbs/main
# NXDB-60a: convert a GGUF into keyed records, prove it rebuilds byte for byte, read embedding rows by key
nxdb model import qwen2.5-coder-1.5b-instruct-q4_k_m.gguf ~/models/coder-nxdb
nxdb model verify ~/models/coder-nxdb && nxdb model show ~/models/coder-nxdb --metadata
nxdb model row ~/models/coder-nxdb token_embd.weight 0 151643 151645
# NXDB-40: why a question got its context; what the store had learned at a moment
nxdb explain ~/stores/dbpedia "Who is Edwin Towler?"
nxdb store history ~/stores/dbpedia --at 2026-12-12T12:00:00Z
# NXDB-43: which tools does this request need? (prints the chosen names and prompt bytes)
nxdb tools route tools.json --request "What is the weather in Paris?" --mode lean

# NXDB-36: upgrade a store built before NXDB-36 to the v2 router once (opens in ms afterwards)
nxdb store compact ~/stores/old-store
nxdb compose ~/stores/dbpedia "rivers of colorado" --sliced auto   # load sliced rows into RAM instead of one-shot
```

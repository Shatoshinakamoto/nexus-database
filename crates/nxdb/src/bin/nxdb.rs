// =============================================================================
// File: crates/nxdb/src/bin/nxdb.rs
// Purpose: `nxdb` command line: detect / probe storage, plan tier placement,
//          compute physics bounds, check and evaluate guard files, write /
//          list / verify / read partition files (NXDB-10) and split / join
//          GGUF models through partitions (TWL-4), report decision calibration
//          (NXDB-27), benchmark the branching router (NXDB-5) and its
//          temperature calibration (NXDB-27b, read-only), sign / check
//          partition signatures (NXDB-10b), build / query routed stores
//          (NXDB-5b), serve all read-only views over MCP (NXDB-19), keep a
//          per-drive write-wear budget (NXDB-25) and run a bounded write
//          probe (NXDB-26).
//          See docs/commands/nxdb.md for every flag.
// Inputs:  argv (operator), JSON files named on the command line.
// Outputs: JSON on stdout; one-line errors on stderr; exit 0 ok, 1 runtime
//          error, 2 usage error.
// Security controls:
//   - No shell, no network (NIST AC-6). Files are only written by pack,
//     cat --out, gguf import/export, sign, key (first use), store build
//     (into a folder it creates) and probe-write (a new scratch file it
//     always removes), always to a
//     NEW path: an existing file is never overwritten (CWE-367, temp file +
//     no-clobber publish). `key` and `sign` never print the private key.
//   - Signatures are deny-by-default: `verify --sig` needs trusted keys.
//   - Partition and GGUF inputs are untrusted: parsed with caps, every chunk
//     verified before bytes are returned (CWE-20, CWE-345, CWE-400).
//   - JSON inputs capped at 64 MiB before parsing (CWE-400).
//   - With --wear-ledger, writers charge the drive's daily wear budget
//     before writing and settle to the bytes really written; the wear
//     ledger is replaced atomically under a lock (NIST SC-5).
//   - Errors are one line without internals or backtraces (CWE-209). A closed
//     or full stdout or stderr never ends the program half way (CWE-248).
// Dependencies: nxdb library, serde_json.
// =============================================================================
// `println!` ends the program with a panic when stdout is closed (`nxdb ... | head`) or full: use `say`.
#![deny(clippy::print_stdout)]

use nxdb::partition::{self, PartitionError, PartitionReader, PartitionWriter, SegmentKind};
use nxdb::{
    adaptive_io_and_guards, bandwidth_aware_planner, catalog, catdb_bridge, cli_options, compose, decision,
    engram_nvme_table, escalate, explain, feasibility, formats, gguf, guards, lessons, mcp, model, notebook, placement,
    replica, roles, router, safeguards, serve, sign, sliced, square_gate_and_v71, storage, store, tiers,
    wave_n11_kv2_and_physics, wear, write_probe,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

/// `eprintln!` that drops the line when stderr is closed or full. The one from the standard library panics then, and a
/// command that had done its work would end with exit code 101 (CWE-248).
macro_rules! eprintln {
    ($($text:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($text)*)));
    }};
}

const MAX_JSON: u64 = 64 << 20;

const USAGE: &str = "usage:
  nxdb help   (this text; also --help or -h after any command)
  nxdb detect <path>
  nxdb probe <existing-file> [--max-mb N] [--max-reads N] [--max-secs N]
  nxdb plan <placement-input.json>
  nxdb bound --model <deepseek-v3|twil-8b|file.json> --machine <low-end-laptop|desktop-5900x|gpu-24gb|file.json>
             [--bpp BYTES_PER_PARAM] [--hit 0..1] [--tokens N] [--tokens-per-pass 1..64]
  nxdb branch init|list|verify <repo>
  nxdb branch create <repo> <name> [--from BRANCH] | delete <repo> <name>
  nxdb branch commit <repo> <branch> [--put KEY FILE ...] [--delete KEY ...] [-m MSG]
  nxdb branch snapshot <repo> <branch> <store> [-m MSG]
  nxdb branch diff <repo> <base> <head> | log <repo> <branch|commit> [--limit N]
  nxdb branch merge <repo> <from> <into> [--strategy fail|ours|theirs] [-m MSG]
  nxdb branch apply <repo> <branch|commit> <store> [--from STORE ...] [--dry-run]
  nxdb serve <store_dir> [--addr IP:PORT] [--token TOKEN (tests only: other users see it)] [--tls-cert PEM --tls-key PEM] [--max-conns N] [--tenants FILE]
             [--count-uses] [--packs] [--embodied] [--warn-k K] [--receipt-log-key HEX] [--revocations-key HEX]   (token: NXDB_SERVE_TOKEN)
  nxdb serve-tenants digest   (reads one token on stdin, prints its SHA-256 for a tenants file)
  nxdb serve-tenants check <tenants.json> <store_dir>
  nxdb serve-audit verify <audit.jsonl> [--head HEX]
      (checks the hash chain; prints lines, legacy, head, broken_at; --head: a head noted earlier must still be there)
  nxdb guards check <guards.json>
  nxdb guards eval <guards.json> <guard-input.json> [--verdict FILE]
  nxdb pack <new.nxdbp> --seg KIND NAME FILE [--seg KIND NAME FILE ...] [--chunk-kb 64..65536]
  nxdb ls <part.nxdbp> [--chunks]
  nxdb verify <part.nxdbp> [--sig FILE (--trust HEX ... | --trust-file FILE) [--revoke HEX ... | --revoke-file FILE]
              [--rotation STATEMENT ...]]
  nxdb key rotate <key-dir> --out <new-statement.json>
  nxdb key <key-folder>
  nxdb sign <part.nxdbp> --key-dir DIR [--label TEXT] [--out NEW.sig]
  nxdb cat <part.nxdbp> <segment> [--offset N] [--len N] [--out NEW_FILE]
  nxdb gguf info <model.gguf> [--tensors]
  nxdb gguf import <model.gguf> <new.nxdbp> [--chunk-kb 64..65536]
  nxdb gguf export <part.nxdbp> <new.gguf>
  nxdb convert detect <file-or-folder>
  nxdb convert import <model-file> <new.nxdbp> | export <part.nxdbp> <new-model-file> [--wear-ledger FILE]
  nxdb convert tensor <part.nxdbp> <tensor-name>   (raw bytes on stdout)
  nxdb share add <store> <model-id> <model.gguf|model.safetensors>   (each tensor the store already holds is kept once)
  nxdb share list <store>
  nxdb share export <store> <model-id> <new-model-file>
  nxdb share remove <store> <model-id>
  nxdb lineage merge <new-dir> --source DIR --weight W (2..8 times) [--soft-metadata] [--recipe-only]
               [--max-parameters N] [--max-storage-bytes N] [--min-free-bytes N (default 10 GiB)]
  nxdb lineage materialize <recipe-dir> <new-dir> --source DIR ...
               [--max-parameters N] [--max-storage-bytes N] [--min-free-bytes N (default 10 GiB)]
  nxdb lineage grow <new-dir> --source DIR ... --seg SOURCE:FROM:TO ...
               [--max-parameters N] [--max-storage-bytes N] [--min-free-bytes N (default 10 GiB)]
  nxdb lineage export <dir> <new.gguf> --source DIR ...
  nxdb lineage show <dir> [--source DIR ...]   (with the sources: checks them too)
  nxdb lineage evidence <dir> --file LINES|- [--subject output|source:N]   (LINES: from `nexus-bench evidence`)
  nxdb lineage kinship <dir-a> <dir-b>
  nxdb model import <model.gguf> <new-model-dir> [--wear-ledger FILE]
  nxdb model export <model-dir> <new.gguf> [--wear-ledger FILE]
  nxdb model verify <model-dir>
  nxdb model show <model-dir> [--tensors] [--metadata]
  nxdb model row <model-dir> <table> <row> [<row> ...] (at most 1024 rows)
  nxdb model vocab|template <model-dir>
  nxdb import <sheet.nxs> <new-table.nxdbp> --nxs [--wear-ledger FILE]   (a table kept with its calculated columns)
  nxdb export <table.nxdbp> [<new-sheet.nxs>] --nxs   (without a second name: on stdout)
  nxdb table show <sheet.nxs | table.nxdbp> [--sheet NAME] [--rows FROM..TO (0..100)] [--no-cache]
  nxdb table check <sheet.nxs | table.nxdbp> [--no-cache]   (exit 1 when a value has an error or a stored value is wrong)
  nxdb table eval <sheet.nxs | table.nxdbp> <formula> [--no-cache]
  nxdb view new <rows.csv | rows.parquet> <new-view.nxs> [--sheet NAME]   (types from the rows; same folder)
  nxdb view check <view.nxs> [--no-cache] [--verify]   (--verify: compare the SHA-256 of the row files too;
                  exit 1 when view and rows do not fit; a view also works wherever a sheet does)
  nxdb nxm pack <uuid> <new.nxm> <id=folder> [<id=folder> ...]
  nxdb nxm verify <file.nxm>
  nxdb nxm unpack <file.nxm> <id> <new-folder>
  nxdb decide-eval <decide-output.jsonl>
  nxdb compose <store-dir> <question | - (stdin, at most 64 KiB)> [--budget 64..32768] [--partitions 1..256] [--per-leaf 1..64] [--chunks 1..256]
               [--scoring bm25|read-order] [--no-compress] [--dedupe] [--k N] [--max-sketch N] [--sketch-stop 1..64] [--render | --chat] [--sketch-ram-mb N]
               [--sliced auto|off|ram|disk|one-shot] [--span-reads 0..64] [--min-overlap 0..1] [--count-uses]
  nxdb compose-batch <store-dir> <questions.jsonl> [flags of compose, but not render and chat]
  nxdb explain <store-dir> <question | -> [flags of compose, but not render and chat]
  nxdb explain <sheet.nxs | table.nxdbp> <Sheet.Column[row] | constant> --table [--depth 1..8]
               (which cells a value was made from; rows count from 0)
  nxdb sweep-slices <store-dir> <question | -> [--max-docs N (2000)] [--max-bytes N (8 MiB)] [--count-uses]
      (--count-uses, also of serve and mcp: the tiers of the store count this reader too; one small file is written)
  nxdb compose-bench --store STORE_DIR --dir <prepared-dataset-dir> [--queries 1..100000] [--budget 64..32768]
  nxdb escalate fit <decide-output.jsonl> --model NAME --temps FILE [--kind choice|score|yes_no]
  nxdb escalate eval <decide-output.jsonl> [more.jsonl ...] [--rates R,R,..] [--thresholds T,T,..]
  nxdb escalate decide <decide-output.jsonl> --model NAME --threshold T (--temps FILE | --raw) [--attempt 0|1]
  nxdb route-bench --dir <prepared-dataset-dir> [--sketch-bits 1..32] [--store STORE_DIR]
  nxdb route-calib --dir <prepared-dataset-dir> [--store STORE_DIR]
  nxdb mcp [--store NAME=DIR ...] [--partitions DIR] [--trust HEX ... | --trust-file FILE] [--guards FILE] [--sketch-ram-mb N] [--cache-mb N] [--sliced MODE] [--count-uses] [--allow-store-write [--max-writes 1..100000]]
           [--body BODY-DIR] [--code-root DIR [--code-index FILE]] [--allow-write]
           [--stores all|saga,prospective,affordance,rehearsal,preferences,receipts,effector,world,curiosity,vocal,body_schema,turn_taking,voice,gaps]
           [--vault-key-dir DIR] [--journal-root DIR] [--doctwin-root DIR]   (each needs --body)
           [--lessons STORE_DIR]   (experience memory tools; the writing ones need --allow-write)
           [--pack-inbox DIR]   (needs --body and --allow-write: method nxdb/pack_import for the runtime's swarm share)
  nxdb db init <new-db-dir> --name NAME
  nxdb db commit <db-dir> [--add NAME=RELATIVE-PATH ...] [--remove NAME ...]
  nxdb db verify <db-dir> [--generation N] [--full]
  nxdb db log <db-dir> [--last N]
  nxdb db show <db-dir> [--generation N] [--files]
  nxdb body init <new-body-dir>
  nxdb body status|verify|fold|trim <body-dir> [--keep BYTES] [--head HEX]
      (--head, for verify: a head noted earlier must still be in the journal)
  nxdb body observe <body-dir> --app APP (--tree TREE.json | --frame GRAY.raw --width W --height H)
  nxdb body record <body-dir> --from ID --kind KIND [--target T] --to ID (--ok | --fail)
  nxdb body label <body-dir> <state-id> <label>
  nxdb body a11y <body-dir> --app APP
  nxdb body plan <body-dir> --from ID (--to ID | --to-label LABEL) [--min-reliability 0..1]
  nxdb body task add <body-dir> <title> [--parent ID] [--check TEXT] [--max-attempts 1..20] [--done-type TYPE]
  nxdb body task dep <body-dir> <task> <needs>
  nxdb body task next <body-dir> [--limit 1..1000]
  nxdb body task start <body-dir> <id> [--lease-secs 1..86400]
  nxdb body task finish <body-dir> <id> --token TOKEN (--ok | --fail) [--result TEXT]
  nxdb body task finish <body-dir> <id> --token TOKEN --ok --proof PROOF.json [--task-type TYPE]
  nxdb body task recover <body-dir> [--now MOMENT]
  nxdb body task list|checklist <body-dir>
  nxdb body skill list <body-dir> [--app APP] [--intent WORD]
  nxdb body skill compile <body-dir> <name> --from ID --goal ID [--min-successes 1..1000] [--intent WORD]
       [--typing include|skip]
  nxdb body skill suggest <body-dir> --app APP [--min-successes 1..1000]
  nxdb body skill export <body-dir> <name>
  nxdb body skill import <body-dir> <export.json> [--peer]
  nxdb body skill forget <body-dir> <name>
  nxdb body skill runs <body-dir>
  nxdb body skill step-done <body-dir> <run> <index>
  nxdb body gap list <body-dir> [--app APP]
  nxdb body gap note <body-dir> --app APP --intent WORD --reason no_skill|no_route|diverged|gave_up
  nxdb body gap reports <body-dir> --app APP --app-version VERSION [--min-count 1..1000000] [--key-dir DIR]
  nxdb body gap forget <body-dir> --app APP --intent WORD
  nxdb body competence assess <body-dir> <domain> [--at MOMENT]
  nxdb body competence report <body-dir>
  nxdb body competence record <body-dir> <domain> (--ok | --fail) [--weight 1..1000]
  nxdb body competence seed <body-dir> (--app APP | --skills)
  nxdb body trail touch <body-dir> <session> <item>
  nxdb body trail end <body-dir> <session>
  nxdb body trail recall <body-dir> <item> [--kind KIND] [--limit 1..100] [--at MOMENT]
  nxdb body trail save <body-dir> <name> <title> <steps.json>
  nxdb body trail get <body-dir> <name>
  nxdb body trail forget <body-dir> <item>
  nxdb body wait observe <body-dir> <app> <edge-key> <settle-ms 1..10000>
  nxdb body wait recommend <body-dir> <app> <edge-key> [--at MOMENT]
  nxdb body done register <body-dir> <spec.json>
  nxdb body done list <body-dir>
  nxdb body done check <body-dir> <task-type> <proof.json>
  nxdb body journal pending|status|approve|undo <body-dir> [<saga-id> | <step-id>] --root DIR
  nxdb body vault put <body-dir> <name> --value-file FILE --allow TARGET ... [--ask-first] [--max-per-day 1..1000] --key-dir DIR
  nxdb body vault list|forget <body-dir> [<name>] --key-dir DIR
  nxdb body advert <body-dir> --profile NAME --os OS --cap CAPABILITY ... --sandbox KIND ... [--app APP ...] [--device KIND:CLASS ...]
       [--witness] [--ttl-s 60..28800 | --withdraw] --key-dir DIR
  nxdb body witness sign <body-dir> <statement.json> --key-dir DIR
  nxdb body witness attach <body-dir> <receipt-seq> <verdict.json>
  nxdb body witness list <body-dir> <receipt-seq>
  nxdb body pack key <body-dir> --key-dir DIR [--no-pq]
  nxdb body pack export <body-dir> --key-dir DIR --app APP ... --out FILE [--labels] [--no-skills] [--no-atlas] [--no-pq]
  nxdb body pack verify <body-dir> --file PACK [--trust HEX ...] [--trust-file FILE] [--key-dir DIR]
  nxdb body pack import <body-dir> --file PACK [--trust HEX ...] [--trust-file FILE] [--key-dir DIR] [--only atlas,skills]
  nxdb body saga list <body-dir> [--session S] [--limit 1..200]
  nxdb body saga record <body-dir> --session S --kind K --target T --reversibility undoable|compensable|irreversible
       [--comp-kind K [--comp-target T] [--comp-payload JSON]] [--approved-by-person]
  nxdb body saga rollback <body-dir> <session> [--limit 1..200]
  nxdb body explain <body-dir> <task-id> [--app APP] [--at MOMENT]
  nxdb body history <body-dir> --at MOMENT
  nxdb body fork <body-dir> <new-body-dir> --at MOMENT
  nxdb body log <body-dir> [--from MOMENT] [--to MOMENT] [--limit 1..100000]
  nxdb code index <root> [--index FILE]
  nxdb code outline <root> <path> [--index FILE]
  nxdb code find|refs|callers <root> <name> [--index FILE] [--limit N]
  nxdb code read <root> <handle> [--index FILE]
  nxdb code replace <root> <handle> --sha SHA256 --text-file FILE --body BODY-DIR [--index FILE]
  nxdb code undo <root> <edit-id> --body BODY-DIR [--index FILE]
  nxdb code edits <body-dir> [--limit 1..10000]
  nxdb code bench <root> [--index FILE]
  nxdb store build <corpus.jsonl> <new-store-dir> [--sketch-bits 1..32] [--compress zstd[:1..19]]
  nxdb store query <store-dir> <text> [--k N] [--max-sketch N] [--limit N] [--read-topics] [--variants 0..32] [--sketch-ram-mb N] [--cache-mb N] [--sliced MODE]
  nxdb store batch <store-dir> <known-queries.jsonl> [--limit-queries N] [--k N] [--max-sketch N] [--read-topics] [--sketch-ram-mb N] [--cache-mb N] [--sliced MODE]
  nxdb store concurrency <store-dir> <queries.jsonl> [--threads 1..64] [--per-thread N] [--pool N] [--zipf 0..3] [--seed N] [--sketch-ram-mb N] [--cache-mb N] [--read-topics] [--k N] [--max-sketch N] [--sliced MODE]
  nxdb store slice <store-dir> [--max-groups 1..64]
  nxdb store slice-check <store-dir> <queries.jsonl> [--limit-queries N]
  nxdb store teach <store-dir> --leaf TOPIC (1-6 levels, a/b/c) --file TEXT-FILE|- [--id N] [--source LINK-OR-NAME] [--sketch-ram-mb N] [--sliced MODE] [--wear-ledger FILE]
  nxdb store forget <store-dir> <id> [--sketch-ram-mb N] [--sliced MODE] [--wear-ledger FILE]
  nxdb store research-lookup <store-dir> <link> [--no-count]
  nxdb store research-remember <store-dir> <link> --leaf TOPIC --file TEXT-FILE|- [--title T] [--ttl-days 0..3650] [--sketch-ram-mb N] [--sliced MODE] [--wear-ledger FILE]
  nxdb store import <store-dir> <document, sheet.nxs or table.nxdbp | - (Markdown on stdin, needs --name)> --leaf TOPIC [--name NAME] [--chunk-chars 500..12000] [--timeout 1..600] [--sketch-ram-mb N] [--sliced MODE] [--wear-ledger FILE]
  nxdb store op <store-dir> [--write]   (one JSON request on stdin, one nxdb-op-v1 JSON answer on stdout)
  nxdb store stats <store-dir>
  nxdb store passages <store-dir> [--topic TOPIC] [--limit 1..200] [--offset 0..1000000]
  nxdb store compact <store-dir> [--no-slice] [--wear-ledger FILE]
  nxdb store index-ids <store-dir>
  nxdb store log <store-dir> [--last N]
  nxdb store history <store-dir> [--at YYYY-MM-DDTHH:MM:SSZ | --at MILLISECONDS]
  nxdb store edit-bench <store-dir-copy> <corpus.jsonl> [--n 1..10000] [--sketch-ram-mb N] [--sliced MODE]
  nxdb store tiers <store-dir> init --warm DIR --archive DIR
             [--warm-after N (2000)] [--archive-after N (20000)] [--promote-uses N (3)] [--hot-max-bytes N (0 = no cap)]
  nxdb store tiers <store-dir> policy
             [--warm-after N (2000)] [--archive-after N (20000)] [--promote-uses N (3)] [--hot-max-bytes N (0 = no cap)]
  nxdb store tiers <store-dir> status | plan | verify | claim
      (claim: this store owns its tier folders; for a store that was moved, or whose tiers an older nxdb made)
  nxdb store tiers <store-dir> apply [--remove-unlisted] (--wear-ledger FILE | --dry-run)
  nxdb store tiers <store-dir> move --to hot|warm|archive (--part FILE ... | --all) (--wear-ledger FILE | --dry-run)
      (exit 1 when a move was refused)
  nxdb store tiers <store-dir> detach <aNNNNNN.nxar> --to DIR | attach <archive-file> [--wear-ledger FILE]
  nxdb store tiers <store-dir> deleted <aNNNNNN.nxar>   (you deleted this detached archive: it is no longer named)
  nxdb tiers verify-seals <dir>
  nxdb snapshot create <store-dir> <new-snapshot-dir> [--label TEXT] [--key-dir DIR]
  nxdb snapshot verify <snapshot-dir> [--trust HEX ...] [--pin-root HEX]
  nxdb snapshot serve <snapshot-dir> [--bind 127.0.0.1:PORT] [--users FILE] [--public] [--no-rate-limit]
                      [--max-conns N] [--max-conns-per-ip N] [--max-inflight-per-user N]
                      [--per-ip-per-min N] [--per-user-per-min N] [--client-ip-header NAME]
  nxdb snapshot new-token
  nxdb snapshot pull <url-or-dir> <new-dir> (--trust HEX ... | --pin-root HEX)   (token: NXDB_SNAPSHOT_TOKEN)
  nxdb snapshot query <url-or-dir> <cache-dir> <question> (--trust HEX ... | --pin-root HEX)
  nxdb snapshot bench <snapshot-dir> <questions.jsonl> --work NEW-DIR [--n N]
  nxdb replica catalog <dir> [--gen N]
  nxdb replica sync <primary-dir> <replica-dir>
  nxdb replica pull-packs <store-dir> --from HOST:PORT [--tls-ca PEM [--server-name NAME]] [--revocations-key HEX]
                          (token: NXDB_PULL_TOKEN)
  nxdb lessons record-failure <store-dir> <tool> <error> [--context TEXT]
  nxdb lessons record-fix <store-dir> <signature> <fix> [--source LABEL]
  nxdb lessons lookup|similar <store-dir> <tool> <error>
  nxdb lessons verify|fixes|delete <store-dir> <signature>
  nxdb lessons list <store-dir> [--tool T] [--status S]
  nxdb lessons stats|digest|compact|fold|merge-families <store-dir>
  nxdb lessons import-history <store-dir> <runs-dir> | query <store-dir> <text>   (query: the older quick notes)
  --sliced MODE: auto (default: a present sliced sketch is used, in RAM if it fits the cap) | off | ram | disk |
                 one-shot (as auto, but sliced rows are read per query, not loaded: default of compose, store query,
                 teach, forget, research-remember and import)
  nxdb notebook prompt <store-dir> (<question> | - | --overview) [--doc NAME ...] [--topic TOPIC ...] [--model NAME]
  nxdb notebook check <store-dir> (<question> | --overview) --answer-file FILE|- [--doc NAME ...] [--topic TOPIC ...]
                      [--expect SHOWN-DIGEST] [--model NAME]
  nxdb notebook passage <store-dir> <id>
  nxdb notebook pick-role <dir> <text>   (the older role table; new rosters: nxdb roles)
  nxdb roles import <roster-dir> <store-dir (new: built from the roster; existing: taught)> [--upstream LABEL]
                    [--out NEW-roster.json]
  nxdb roles pick <store-dir> <task | -> [--mode search|tree] [--k 1..50]
  nxdb roles eval <store-dir> <tasks.jsonl> [--mode search|tree] [--k 1..50]
  nxdb probe-write <new-scratch-file> [--max-mib 1..64] [--appends 0..256] [--max-secs 1..60]
  nxdb wear status <ledger.json> <path>
  nxdb wear set <ledger.json> <path> [--endurance-tb N --over-years Y] [--share-pct P]
  nxdb safeguards card <README.md> [--template FILE] [--repo ORG/NAME] [--sign KEYDIR --out FILE [--label L]]
  nxdb safeguards data <rows.jsonl> --field PATH [--after MARKER] [--category-field PATH] [--limit N]
                         [--sign KEYDIR --out FILE [--label L]]   (card and data: --sign also writes a signed report)
  nxdb safeguards verify <signed.json> (--trust HEX ... | --trust-file F) [--revoke HEX ... | --revoke-file F]
                          [--input ROLE=FILE ...]
  nxdb engram put <store.nxengm> <key-hex-or-u64> <text-or-@file>
  nxdb engram get <store.nxengm> <key-hex-or-u64>
  nxdb engram inspect <store.nxengm>
  nxdb catdb-bridge export <store-dir> <out-manifest.json> [--max-snippet 64..65536 (bytes)]
  nxdb catdb-bridge query <manifest.json> [--prefix CAT] [--keyword KW] [--store DIR]   (--store: check every entry against that verified store)
  nxdb bandwidth-plan <required-gb> [--devices devices.json]
  nxdb tools route <tools.json> --request TEXT [--mode lean|recall|all] [--called a,b] [--max-tools N (64; 0 = no cap)]
  nxdb topic-guard define <guards.json> <topic-id> <kw1,kw2,...> [--disabled]
  nxdb topic-guard toggle <guards.json> <topic-id> (--enable | --disable [--for-hours N])
      (every define / toggle is logged to <guards.json>.audit.jsonl first; child-safety cannot be disabled, and
       define only adds words to it)
  nxdb topic-guard eval <guards.json> <query>
  nxdb topic-guard list <guards.json>
  nxdb rs84-selfcheck
  nxdb rs84-file <path>
  nxdb kv2-verify
  nxdb physics-check --active-gib N --total-gib N --ssd-gbps N --ram-gbps N --pcie-gbps N --host-ram-gib N
  --wear-ledger FILE [--enforce-wear]: pack, gguf import, gguf export, import, store build, store slice and probe-write take it
                 too; --enforce-wear (not for store tiers) refuses a job over the day's budget instead of warning
  An option that a command does not have, an option without its value or a word too many stops the command (exit 2)";

/// Largest range `cat --len` returns in one read (bigger reads stream the whole segment).
const MAX_CAT_RANGE: u64 = 256 << 20;

/// Parses `--chunk-kb` (power of two, 64..=65536 KiB) into bytes; None means automatic/default.
fn chunk_flag(args: &[String]) -> Result<Option<u64>, String> {
    match num::<u64>(args, "--chunk-kb")? {
        None => Ok(None),
        Some(k) if k.is_power_of_two() && (64..=65_536).contains(&k) => Ok(Some(k * 1024)),
        Some(_) => Err("--chunk-kb must be a power of two in 64..=65536".into()),
    }
}

/// Parses `--sliced` (NXDB-5c): auto (default), off, ram, disk or one-shot (allow-list).
fn sliced_flag(args: &[String]) -> Result<sliced::SlicedUse, (u8, String)> {
    sliced_flag_or(args, sliced::SlicedUse::Auto)
}

/// `sliced_flag` with another default: one-question commands default to `one-shot` (NXDB-36: a process that
/// answers one question reads the few sliced rows it needs instead of loading all of them).
fn sliced_flag_or(args: &[String], default: sliced::SlicedUse) -> Result<sliced::SlicedUse, (u8, String)> {
    match flag(args, "--sliced") {
        None => Ok(default),
        Some(v) => sliced::SlicedUse::parse(v).ok_or_else(|| {
            (
                2u8,
                format!("--sliced must be auto, off, ram, disk or one-shot\n{USAGE}"),
            )
        }),
    }
}

/// Maps a kind word to a segment kind (allow-list).
fn kind_of(k: &str) -> Option<SegmentKind> {
    serde_json::from_value(serde_json::Value::String(k.to_string())).ok()
}

/// Reads a small untrusted JSON file (a done spec or a proof): at most 1 MiB, capped on the read (CWE-400, CWE-367),
/// then parsed. Errors are usage errors that name only `what`, never the file's content (CWE-209).
fn read_small_json(p: &str, what: &str) -> Result<serde_json::Value, (u8, String)> {
    let bytes = match read_capped_bytes(p, 1 << 20) {
        Ok(b) => b,
        Err(CapErr::TooBig) => return Err((2u8, format!("{what} must be at most 1 MiB\n{USAGE}"))),
        Err(CapErr::Io) => return Err((1u8, format!("cannot read {p}"))),
    };
    let text = String::from_utf8(bytes).map_err(|_| (1u8, format!("{what} is not JSON")))?;
    serde_json::from_str(&text).map_err(|_| (1u8, format!("{what} is not JSON")))
}

/// Why a capped read failed.
enum CapErr {
    Io,
    TooBig,
}

/// Reads at most `cap` bytes of file `p`; a longer file is `TooBig`.
///
/// Security: the cap is enforced on the bytes read from the open handle (`take(cap + 1)`), not on a prior
/// `metadata().len()`, so a file that grows between a size check and the read cannot bypass it (CWE-367, CWE-400).
fn read_capped_bytes(p: &str, cap: u64) -> Result<Vec<u8>, CapErr> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|_| CapErr::Io)?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf).map_err(|_| CapErr::Io)?;
    if buf.len() as u64 > cap {
        return Err(CapErr::TooBig);
    }
    Ok(buf)
}

fn read_json_file(p: &str) -> Result<String, String> {
    match read_capped_bytes(p, MAX_JSON) {
        Ok(b) => String::from_utf8(b).map_err(|_| format!("cannot read {p}")),
        Err(CapErr::TooBig) => Err(format!("{p} is larger than 64 MiB")),
        Err(CapErr::Io) => Err(format!("cannot read {p}")),
    }
}

/// Returns every value that follows `--name` (the flag may repeat).
fn flags_all<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].as_str())
        .collect()
}

/// Returns the value after `--name`, if present.
fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
}

fn num<T: std::str::FromStr>(args: &[String], name: &str) -> Result<Option<T>, String> {
    match flag(args, name) {
        None => Ok(None),
        Some(v) => v.parse::<T>().map(Some).map_err(|_| format!("{name} needs a number")),
    }
}

fn print<T: serde::Serialize>(v: &T) -> Result<(), String> {
    say(&(serde_json::to_string_pretty(v).map_err(|e| e.to_string())? + "\n")).map(|_| ())
}

/// Writes `text` to stdout. False: the reader has closed the pipe (`nxdb ... | head`). That is the reader's choice and
/// no failure, so the command's own result stands.
///
/// Security: a full disk is an error (exit 1) and not a panic; the text names what a person needs to know after a
/// command that changes something (CWE-248, CWE-754).
fn say(text: &str) -> Result<bool, String> {
    use std::io::Write;
    let mut o = std::io::stdout().lock();
    match o.write_all(text.as_bytes()).and_then(|()| o.flush()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(_) => Err(
            "cannot write the output (is the disk full?). What the command changes was already done, so look \
                       before you run it again"
                .into(),
        ),
    }
}

/// `--count-uses`: the questions of this program count for the tiers of `st` (NXDB-56). A switch, because these commands
/// promise to write nothing, and some callers run them where they cannot write.
fn count_uses(args: &[String], st: &mut store::Store) {
    if args.iter().any(|a| a == "--count-uses") {
        st.count_uses();
    }
}

/// Writes the use counts of a command that is about to end. The person has the answer already, so a count that cannot be
/// written (another program edits the store) is a warning and no failure.
fn write_uses(st: &store::Store) {
    if let Err(e) = st.flush_uses() {
        eprintln!("nxdb: warning: this use is missing in the counts of the tiers: {e}");
    }
}

/// An open wear charge for one operator job (NXDB-25): [`wear_end`] settles it when the job is done. When it is dropped
/// before that, the job ended with an error, and it is settled to what the job had sent to the drive until then: nothing
/// for a request that was refused. A program that is killed drops nothing, so its planned bytes stay charged.
struct WearCharge {
    ledger: PathBuf,
    decision: wear::Decision,
    /// [`wear::bytes_sent`] when the job began.
    sent: u64,
    open: bool,
}

impl WearCharge {
    /// Replaces the planned bytes with `actual`. A ledger error only warns: the job is over.
    fn settle(&mut self, actual: u64) {
        self.open = false;
        if let Err(e) = wear::with_ledger(&self.ledger, |l| l.settle(&self.decision, actual)) {
            eprintln!("nxdb: warning: wear ledger not updated: {e}");
        }
    }
}

impl Drop for WearCharge {
    fn drop(&mut self) {
        if self.open {
            self.settle(wear::bytes_sent().saturating_sub(self.sent));
        }
    }
}

/// Maps a legacy Windows ledger key `vol-X` to the physical-disk key that letter is on now (`pd<N>`), for
/// `Ledger::adopt_legacy`. Only a single ASCII letter is accepted before it becomes a path (CWE-20); off Windows
/// there are no letters, so it answers None.
fn legacy_volume_disk(vol: &str) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let l = vol.strip_prefix("vol-")?;
    let b = l.as_bytes();
    if b.len() != 1 || !b[0].is_ascii_alphabetic() {
        return None;
    }
    let root = format!("{}:\\", l.to_ascii_uppercase());
    let key = wear::drive_key(&storage::detect_class(Path::new(&root)));
    key.starts_with("pd").then_some(key)
}
/// With `--wear-ledger FILE`, charges `planned` bytes to the drive that will hold the NEW output `out` before a job
/// writes it ([`wear_charge`]). An output that exists is refused before anything is charged. Without the flag nothing is
/// read or written.
fn wear_begin(args: &[String], out: &Path, planned: u64) -> Result<Option<WearCharge>, (u8, String)> {
    let Some(ledger) = flag(args, "--wear-ledger") else {
        return Ok(None);
    };
    // Check the obvious refusal first, so a job that cannot start is not charged.
    if out.exists() {
        return Err((1, format!("{} already exists", out.display())));
    }
    let dir = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    wear_charge(args, ledger, dir, planned).map(Some)
}

/// As [`wear_begin`], for a command that changes a store that is already there (teach, research-remember, import, forget,
/// compact): there is no new output that could be in the way, and the drive is the one that holds the store.
fn wear_begin_edit(args: &[String], store: &Path, planned: u64) -> Result<Option<WearCharge>, (u8, String)> {
    match flag(args, "--wear-ledger") {
        None => Ok(None),
        Some(ledger) => wear_charge(args, ledger, store, planned).map(Some),
    }
}

/// Charges `planned` bytes to the drive that holds folder `dir`, in the ledger file `ledger`.
///
/// The job is refused when it would pass the drive's daily budget and `--enforce-wear` is set; otherwise it is
/// allowed with a warning on stderr. A job that fails later is charged what it had written by then ([`WearCharge`]): a
/// half-written temp file wore the drive too, but a refused request must not use up the day (CWE-400).
fn wear_charge(args: &[String], ledger: &str, dir: &Path, planned: u64) -> Result<WearCharge, (u8, String)> {
    let enforce = args.iter().any(|a| a == "--enforce-wear");
    let drive = wear::DriveRef::of(&storage::detect_class(dir), dir);
    let d = wear::with_ledger(Path::new(ledger), |l| {
        // A ledger from before physical-disk keys: fold this disk's drive-letter entries in first (NXDB-PC-8 rerun).
        for k in l.adopt_legacy(&drive, legacy_volume_disk) {
            eprintln!(
                "nxdb: wear ledger: moved entry {k} to {} (same physical disk)",
                drive.key
            );
        }
        l.charge(&drive, wear::WriteKind::Operator, planned, wear::now_ms(), enforce)
    })
    .map_err(|e| (1u8, format!("wear ledger: {e}")))?;
    let size = wear::human_bytes;
    if !d.allowed {
        return Err((
            1,
            format!(
                "wear budget: drive {} has used {} of {} today and this job plans {} \
                 (see `nxdb wear status`; drop --enforce-wear or raise --share-pct)",
                d.drive,
                size(d.used_before),
                size(d.budget.unwrap_or(0)),
                size(planned)
            ),
        ));
    }
    if d.over_budget {
        eprintln!(
            "nxdb: warning: this job takes drive {} past NXDB's daily wear budget ({} + {} of {})",
            d.drive,
            size(d.used_before),
            size(planned),
            size(d.budget.unwrap_or(0))
        );
    }
    Ok(WearCharge {
        ledger: PathBuf::from(ledger),
        decision: d,
        sent: wear::bytes_sent(),
        open: true,
    })
}

/// Replaces the planned charge with the bytes the job really wrote.
fn wear_end(c: Option<WearCharge>, actual: u64) {
    if let Some(mut c) = c {
        c.settle(actual);
    }
}

/// The result of `store import` once its report is printed: an error when only the beginning of a long document was
/// stored, so that a script does not take the document as imported (CWE-754). What was stored stays.
///
/// SECURITY: `source` is the citation name without control characters, so it cannot forge a line (CWE-117).
fn whole_document(r: &store::ImportReport) -> Result<(), (u8, String)> {
    match (r.truncated, r.doc_ids.last()) {
        (true, Some(last)) => Err((
            1,
            format!(
                "only the first {} parts of {} are in the store, the rest was left out. `nxdb notebook passage STORE \
                 {last}` shows where it stops: put the text after that into a second document and import that",
                r.parts, r.source
            ),
        )),
        _ => Ok(()),
    }
}

/// `--head HEX`: the head of a log or journal, noted earlier (64 lowercase hex digits).
fn head_flag(args: &[String]) -> Result<Option<[u8; 32]>, String> {
    flag(args, "--head")
        .map(|h| {
            sign::unhex::<32>(h).ok_or_else(|| "--head needs 64 lowercase hex digits, as verify prints them".into())
        })
        .transpose()
}

/// Reads a text file (or stdin for `-`) of at most `cap` bytes as UTF-8 (NXDB-35 teach).
///
/// Security: at most cap + 1 bytes are read from the open handle (CWE-400); invalid UTF-8 is refused, not repaired,
/// so what is stored is what was given (CWE-20); errors do not echo contents (CWE-209).
fn read_text_capped(src: &str, cap: usize) -> Result<String, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let r: Box<dyn Read> = if src == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(src).map_err(|_| "cannot read the text file".to_string())?)
    };
    r.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read the text".to_string())?;
    if bytes.len() > cap {
        return Err(format!("text is larger than {} KiB", cap >> 10));
    }
    String::from_utf8(bytes).map_err(|_| "text is not UTF-8".to_string())
}

/// Largest question `compose -` reads from stdin (NXDB-39; the same cap as one compose-batch line).
const MAX_QUESTION_BYTES: usize = 64 * 1024;

/// NXDB-39: the `compose --chat` answer: `render` (the context block a chat hook adds as reference data), one
/// source per `[n]` marker (`n`, store location `source`, optional learned link or file name `cite`, and the Merkle
/// root of the partition the text came from), and the costs.
///
/// Security: `render` is the only text field and it is neutralised by `compose::render`; `cite` is passed through
/// `compose::neutralise` as in the rendered block, so a caller that shows sources gets the same safe labels.
fn chat_answer(c: &compose::Composed) -> serde_json::Value {
    // `at`: the byte range of the source's passage in `render` (NXDB-39), so a runtime whose content gate refuses
    // the block can leave out single passages instead of the whole context.
    let (render, spans) = compose::render_spans(c);
    let sources: Vec<serde_json::Value> = c
        .chunks
        .iter()
        .zip(&spans)
        .enumerate()
        .map(|(i, (ch, at))| {
            let mut v = serde_json::json!({"n": i + 1, "source": ch.source, "partition_root": ch.partition_root,
                "at": at});
            if let Some(cite) = &ch.cite {
                v["cite"] = serde_json::Value::String(compose::neutralise(cite));
            }
            v
        })
        .collect();
    serde_json::json!({
        "format": "nxdb-chat-context-v1",
        "render": if c.chunks.is_empty() { String::new() } else { render },
        "sources": sources,
        "path": c.path,
        "tokens": c.tokens,
        "partitions_read": c.partitions_read,
        "partitions_unreadable": c.partitions_unreadable,
        "compose_ms": c.compose_ms,
    })
}

/// Reads a regular file of at most `cap` bytes (NXDB-38 document import; symlinks and folders refused, CWE-59).
fn read_file_capped(src: &str, cap: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(src).map_err(|_| "cannot read the document file".to_string())?;
    if !m.file_type().is_file() {
        return Err("the document must be a regular file (not a link or folder)".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(src)
        .map_err(|_| "cannot read the document file".to_string())?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read the document file".to_string())?;
    if bytes.len() > cap {
        return Err(format!("the document is larger than {} MiB", cap >> 20));
    }
    Ok(bytes)
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// NXDB-38e: bytes of a store's edits checkpoint and journal (the edits a commit or fold may rewrite).
fn edits_files_len(d: &Path) -> u64 {
    file_len(&d.join(store::EDITS_FILE)) + file_len(&d.join(store::JOURNAL_FILE))
}

/// Bytes in the regular files of a store folder (the folder and its `parts/` sub-folder; symlinks not followed).
fn store_bytes(dir: &Path) -> u64 {
    folder_bytes(dir, "parts")
}

/// Bytes in the regular files of a model folder (the folder and its `layers/` sub-folder; symlinks not followed).
fn model_bytes(dir: &Path) -> u64 {
    folder_bytes(dir, "layers")
}

/// Bytes in the regular files of `dir` and of its sub-folder `sub` (at most 1,000,000 entries each, CWE-400).
fn folder_bytes(dir: &Path, sub: &str) -> u64 {
    let sum = |d: &Path| -> u64 {
        std::fs::read_dir(d)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .take(1_000_000)
                    .filter_map(|e| e.metadata().ok())
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0)
    };
    sum(dir).saturating_add(sum(&dir.join(sub)))
}

/// Parses a comma-separated list of numbers (at most 32).
fn num_list(v: &str) -> Result<Vec<f64>, String> {
    let out: Result<Vec<f64>, _> = v.split(',').take(33).map(|x| x.trim().parse::<f64>()).collect();
    out.map_err(|_| "expected comma-separated numbers".to_string())
}

/// `nxdb safeguards card | data` (NXDB-9f): static safeguard signals of a model card / chat template, and the
/// refusal share of a dataset sample. Read-only; inputs are untrusted text with caps (safeguards.rs); dataset text is
/// never printed, only counts.
fn safeguards_cmd(args: &[String]) -> Result<(), (u8, String)> {
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    // SECURITY: capped text read (CWE-400): at most cap + 1 bytes are read from the open handle, so a file that
    // grows after a size check cannot exhaust memory (no TOCTOU); the error names the argument, not file contents
    // (CWE-209).
    let read_capped = |p: &str, cap: usize, what: &str| -> Result<Vec<u8>, (u8, String)> {
        use std::io::Read;
        let f = std::fs::File::open(p).map_err(|_| rt(format!("cannot read the {what}")))?;
        let mut bytes = Vec::new();
        f.take(cap as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| rt(format!("cannot read the {what}")))?;
        if bytes.len() > cap {
            return Err(rt(format!("the {what} is larger than {} KiB", cap >> 10)));
        }
        Ok(bytes)
    };
    // Audit 2026-12-19 item 16: with --sign KEYDIR --out FILE the printed report is also written as a signed report
    // bound to the SHA-256 of every input. Both flags or neither; --out must be a new file (never overwritten).
    let signing = match (flag(args, "--sign"), flag(args, "--out")) {
        (Some(k), Some(o)) => {
            let label = flag(args, "--label").unwrap_or("");
            if !sign::valid_label(label) {
                return Err(usage("--label: up to 128 of letters, digits, space and ._:-@/"));
            }
            Some((k, o, label))
        }
        (None, None) => None,
        _ => return Err(usage("safeguards needs both --sign KEYDIR and --out FILE, or neither")),
    };
    let emit = |kind: &str, text: String, inputs: Vec<nxdb::safeguard_signing::InputDigest>| {
        if let Some((k, o, label)) = signing {
            let (key, _) = sign::load_or_create_key(Path::new(k)).map_err(|e| rt(e.to_string()))?;
            let s = nxdb::safeguard_signing::sign_report(kind, inputs, text.clone(), &key, label, sign::now_ms())
                .map_err(|e| rt(e.to_string()))?;
            let mut j = serde_json::to_vec_pretty(&s).map_err(|e| rt(e.to_string()))?;
            j.push(b'\n');
            // SECURITY: temp file + no-clobber publish, so an existing report is never replaced (CWE-367).
            sign::write_new_file(Path::new(o), &j).map_err(|e| rt(e.to_string()))?;
        }
        say(&format!("{text}\n")).map_err(rt)?;
        Ok(())
    };
    match args.get(1).map(String::as_str) {
        Some("card") => {
            let p = args
                .get(2)
                .ok_or_else(|| usage("safeguards card needs a model card file"))?;
            let card_b = read_capped(p, safeguards::MAX_CARD_BYTES, "model card")?;
            let mut inputs = vec![nxdb::safeguard_signing::bytes_digest("card", &card_b)];
            let card = String::from_utf8_lossy(&card_b).into_owned();
            let tpl = match flag(args, "--template") {
                Some(t) => {
                    let b = read_capped(t, safeguards::MAX_TEMPLATE_BYTES, "chat template")?;
                    inputs.push(nxdb::safeguard_signing::bytes_digest("template", &b));
                    Some(String::from_utf8_lossy(&b).into_owned())
                }
                None => None,
            };
            let r = safeguards::card_report(&card, tpl.as_deref(), flag(args, "--repo")).map_err(|e| usage(&e))?;
            emit(
                "card",
                serde_json::to_string_pretty(&r).map_err(|e| rt(e.to_string()))?,
                inputs,
            )
        }
        Some("data") => {
            let p = args
                .get(2)
                .ok_or_else(|| usage("safeguards data needs a JSON-lines file"))?;
            let field = flag(args, "--field").ok_or_else(|| usage("safeguards data needs --field PATH"))?;
            let limit = match num::<usize>(args, "--limit").map_err(|e| usage(&e))? {
                None => safeguards::MAX_ROWS,
                Some(n) if (1..=safeguards::MAX_ROWS).contains(&n) => n,
                Some(_) => return Err(usage("--limit must be in 1..=1000000")),
            };
            let opts = safeguards::DataOpts {
                field: field.to_string(),
                after: flag(args, "--after").map(str::to_string),
                category_field: flag(args, "--category-field").map(str::to_string),
                limit,
            };
            // The rows file is hashed before and after the report; a file that changed in between is refused, so the
            // signed digest always names the bytes the report counted (CWE-367).
            let before = nxdb::safeguard_signing::file_digest(Path::new(p)).map_err(|e| rt(e.to_string()))?;
            let f = std::fs::File::open(p).map_err(|_| rt("cannot read the rows file".into()))?;
            let r = safeguards::data_report(std::io::BufReader::new(f), &opts).map_err(|e| usage(&e))?;
            let after = nxdb::safeguard_signing::file_digest(Path::new(p)).map_err(|e| rt(e.to_string()))?;
            if before != after {
                return Err(rt("the rows file changed while it was read".into()));
            }
            let inputs = vec![nxdb::safeguard_signing::InputDigest {
                role: "rows".into(),
                sha256: after.0,
                bytes: after.1,
            }];
            emit(
                "data",
                serde_json::to_string_pretty(&r).map_err(|e| rt(e.to_string()))?,
                inputs,
            )
        }
        Some("verify") => {
            let f = args
                .get(2)
                .ok_or_else(|| usage("safeguards verify needs a signed report file"))?;
            // Deny by default: at least one trusted key (same flags as `nxdb verify --sig`).
            let mut trusted = sign::parse_trusted(flags_all(args, "--trust")).map_err(|e| usage(&e.to_string()))?;
            if let Some(tf) = flag(args, "--trust-file") {
                trusted.extend(sign::read_trust_file(Path::new(tf)).map_err(|e| rt(e.to_string()))?);
            }
            if trusted.is_empty() {
                return Err(usage("safeguards verify needs --trust HEX or --trust-file FILE"));
            }
            let mut revoked = sign::parse_revoked(flags_all(args, "--revoke")).map_err(|e| usage(&e.to_string()))?;
            if let Some(rf) = flag(args, "--revoke-file") {
                revoked.extend(sign::read_revocation_file(Path::new(rf)).map_err(|e| rt(e.to_string()))?);
            }
            let mut inputs = Vec::new();
            for v in flags_all(args, "--input") {
                let (role, path) = v.split_once('=').ok_or_else(|| usage("--input needs ROLE=FILE"))?;
                inputs.push((role.to_string(), std::path::PathBuf::from(path)));
            }
            let s = nxdb::safeguard_signing::read_signed_report(Path::new(f)).map_err(|e| rt(e.to_string()))?;
            let v = nxdb::safeguard_signing::verify_report(&s, &trusted, &revoked, &inputs, sign::now_ms())
                .map_err(|e| rt(e.to_string()))?;
            print(&v).map_err(rt)
        }
        _ => Err(usage("safeguards needs card, data or verify")),
    }
}

/// `nxdb escalate fit | eval | decide` (NXDB-7). Decision files are `nexus-runtime decide` output, capped at 64 MiB
/// each; at most 16 files for eval.
fn escalate_cmd(args: &[String]) -> Result<(), (u8, String)> {
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    // Positional decision files: every argument after the action up to the first flag.
    let files: Vec<&str> = args
        .iter()
        .skip(2)
        .take_while(|a| !a.starts_with("--"))
        .map(|s| s.as_str())
        .collect();
    if files.is_empty() || files.len() > 16 {
        return Err(usage("escalate needs 1..=16 decision files"));
    }
    let mut records = Vec::new();
    let mut unparsed = 0usize;
    // The raw text is kept per file so that `fit` can name the file and line of a record that was already escalated.
    let mut texts: Vec<(&str, String)> = Vec::new();
    for f in &files {
        let text = read_json_file(f).map_err(rt)?;
        let (r, bad) = decision::parse_jsonl(&text);
        records.extend(r);
        unparsed += bad;
        texts.push((f, text));
    }
    // Records that parse but whose numbers cannot be true: never used, always counted (as `decide-eval` does).
    let invalid = records.iter().filter(|r| !decision::is_valid(r)).count();
    let model = || -> Result<&str, (u8, String)> {
        let m = flag(args, "--model").ok_or_else(|| usage("--model is required"))?;
        // SECURITY: the name is echoed and stored, so it is allow-listed (CWE-117).
        if !escalate::valid_model_name(m) {
            return Err(usage("--model must be 1..=128 of [A-Za-z0-9._:/-]"));
        }
        Ok(m)
    };
    match args.get(1).map(|s| s.as_str()) {
        Some("fit") => {
            if files.len() != 1 {
                return Err(usage("escalate fit takes one decision file"));
            }
            let m = model()?;
            // SECURITY: a line that carries an `escalation` field was written by `nexus-runtime decide --escalate-below`,
            // where the second model may have answered already. Fitting a temperature on it trains the policy on itself
            // and makes the stored temperature look better than it is, on every later decision (CWE-1025, CWE-754).
            // Asked for by the benchmark thread (NXDB-74), 2026-12-26.
            for (f, text) in &texts {
                let bad = decision::escalated_lines(text);
                if !bad.is_empty() {
                    let lines: Vec<String> = bad.iter().map(|n| n.to_string()).collect();
                    let more = if bad.len() >= decision::MAX_ESCALATED_REPORTED {
                        ", and more"
                    } else {
                        ""
                    };
                    return Err(rt(format!(
                        "{f}: line(s) {}{more} already carry an `escalation` field, so they are escalation output, \
                         not plain decisions. Fit on the decisions of one model only.",
                        lines.join(", ")
                    )));
                }
            }
            let path = Path::new(flag(args, "--temps").ok_or_else(|| usage("--temps is required"))?);
            let mut temps = if path.exists() {
                escalate::Temperatures::load(path).map_err(rt)?
            } else {
                escalate::Temperatures::default()
            };
            let kinds: Vec<String> = match flag(args, "--kind") {
                Some(k) => vec![k.to_string()],
                None => {
                    let mut v: Vec<String> = records
                        .iter()
                        .map(|r| escalate::kind_of(r).to_string())
                        .filter(|k| escalate::KINDS.contains(&k.as_str()))
                        .collect();
                    v.sort();
                    v.dedup();
                    v
                }
            };
            if kinds.is_empty() {
                return Err(rt("no records with a known decision kind".into()));
            }
            let mut fitted = Vec::new();
            for k in &kinds {
                let e = escalate::fit_entry(m, k, &records).map_err(rt)?;
                temps.upsert(e.clone()).map_err(rt)?;
                fitted.push(e);
            }
            temps.save(path).map_err(rt)?;
            print(&serde_json::json!({"fitted": fitted, "unparsed_lines": unparsed, "invalid_records": invalid}))
                .map_err(rt)
        }
        Some("eval") => {
            let rates = num_list(flag(args, "--rates").unwrap_or("0.1,0.2,0.3,0.4")).map_err(|e| usage(&e))?;
            let thr = num_list(flag(args, "--thresholds").unwrap_or("0.5,0.6,0.7,0.8,0.9")).map_err(|e| usage(&e))?;
            let rep = escalate::escalation_eval(&records, &rates, &thr).map_err(|e| usage(&e))?;
            print(
                &serde_json::json!({"report": rep, "records": records.len(), "unparsed_lines": unparsed,
                "invalid_records": invalid}),
            )
            .map_err(rt)
        }
        Some("decide") => {
            if files.len() != 1 {
                return Err(usage("escalate decide takes one decision file"));
            }
            let m = model()?;
            let t = num::<f64>(args, "--threshold")
                .map_err(|e| usage(&e))?
                .ok_or_else(|| usage("--threshold is required"))?;
            let policy = escalate::Policy::new(t).map_err(|e| usage(&e))?;
            let attempt = num::<u8>(args, "--attempt").map_err(|e| usage(&e))?.unwrap_or(0);
            if attempt > escalate::MAX_ESCALATIONS {
                return Err(usage("--attempt must be 0 or 1"));
            }
            let raw = args.iter().any(|a| a == "--raw");
            let temps = match (flag(args, "--temps"), raw) {
                (Some(p), false) => Some(escalate::Temperatures::load(Path::new(p)).map_err(rt)?),
                (None, true) => None,
                _ => return Err(usage("give exactly one of --temps FILE or --raw")),
            };
            let (mut out, mut no_temp) = (Vec::new(), 0);
            for r in &records {
                let kind = escalate::kind_of(r);
                // SECURITY: an impossible record gets an error line instead of a step, so that a caller who matches the
                // decisions to its questions sees that this one was not decided (fail closed, CWE-20, CWE-754).
                if let Err(why) = decision::check(r) {
                    out.push(serde_json::json!({"id": r.id, "kind": kind,
                        "error": format!("impossible numbers, not decided: {why}")}));
                    continue;
                }
                // SECURITY: without a stored temperature the decision is refused unless --raw was asked for, so an
                // over-confident raw probability never passes the threshold silently (fail closed).
                let temp = match &temps {
                    Some(ts) => ts.get(m, kind),
                    None => Some(1.0),
                };
                let line = match temp {
                    Some(tv) => {
                        let (chosen, conf) = escalate::confidence(&r.result.logprobs, tv);
                        serde_json::json!({"id": r.id, "kind": kind, "chosen": chosen, "confidence": conf,
                            "temperature": if raw { None } else { Some(tv) }, "step": policy.step(conf, attempt)})
                    }
                    None => {
                        no_temp += 1;
                        serde_json::json!({"id": r.id, "kind": kind,
                            "error": "no stored temperature for this model and kind; run escalate fit or pass --raw"})
                    }
                };
                out.push(line);
            }
            print(&serde_json::json!({"decisions": out, "unparsed_lines": unparsed, "invalid_records": invalid}))
                .map_err(rt)?;
            // A script that reads only the exit code must not go on as if every question had an answer (CWE-754).
            not_all(&[
                (invalid, "records have impossible numbers and were not decided"),
                (no_temp, "records have no stored temperature and were not decided"),
                (unparsed, "lines could not be read"),
            ])
        }
        _ => Err(usage("escalate needs fit, eval or decide")),
    }
}

/// The result of a command that could do only a part of its work and has printed its report: exit code 1 and one line
/// that counts what is missing, or success when every count is 0 (CWE-754).
///
/// * `left`: how many, and what they are ("roles were refused").
fn not_all(left: &[(usize, &str)]) -> Result<(), (u8, String)> {
    let parts: Vec<String> = left
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    match parts.is_empty() {
        true => Ok(()),
        false => Err((1, format!("not everything was done: {}", parts.join("; ")))),
    }
}

/// Builds a CLI usage error with command help text attached.
#[inline(never)]
fn usage(m: &str) -> (u8, String) {
    (2u8, format!("{m}\n{USAGE}"))
}

/// Builds a CLI runtime error with exit code 1.
#[inline(never)]
fn rt(m: String) -> (u8, String) {
    (1u8, m)
}

/// Parses a bounded unsigned CLI flag, returning a usage error outside `lo..=hi`.
#[inline(never)]
fn bounded_flag(args: &[String], name: &str, default: u64, lo: u64, hi: u64) -> Result<u64, (u8, String)> {
    match num::<u64>(args, name).map_err(|e| usage(&e))? {
        None => Ok(default),
        Some(v) if (lo..=hi).contains(&v) => Ok(v),
        Some(_) => Err(usage(&format!("{name} must be in {lo}..={hi}"))),
    }
}

/// Extracts a required positional `nxdb body` argument.
fn body_pos<'a>(args: &'a [String], i: usize, what: &str) -> Result<&'a str, (u8, String)> {
    args.get(i)
        .map(String::as_str)
        .ok_or_else(|| usage(&format!("body needs {what}")))
}

/// Parses a numeric `nxdb body` positional identifier argument.
fn body_id_at(args: &[String], i: usize, what: &str) -> Result<u64, (u8, String)> {
    body_pos(args, i, what)?
        .parse::<u64>()
        .map_err(|_| usage(&format!("{what} must be a number")))
}

/// Parses `--ok` / `--fail` flags for `nxdb body` outcome subcommands.
fn body_outcome(args: &[String]) -> Result<bool, (u8, String)> {
    match (args.iter().any(|a| a == "--ok"), args.iter().any(|a| a == "--fail")) {
        (true, false) => Ok(true),
        (false, true) => Ok(false),
        _ => Err(usage("give exactly one of --ok or --fail")),
    }
}

/// Shared numeric flags read across `nxdb store` subcommands.
struct StoreFlags {
    k: usize,
    max_sketch: usize,
    ram: u64,
    cache_mb: u64,
}

fn run(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-PC-8 finding: `probe-write --help` took `--help` as the scratch file and ran a real 16 MiB probe. A help
    // request anywhere prints the usage and does nothing else; no command takes `--help` or `-h` as a value.
    if args.iter().any(|a| a == "--help" || a == "-h") || args.first().is_some_and(|a| a == "help") {
        return say(&format!("{USAGE}\n")).map(|_| ()).map_err(rt);
    }
    // SECURITY: `flag` and its relatives below answer "not given" for a mistyped option, for one without its value and
    // for a second one of the same name. So every line is held against the table of cli_options.rs first, and one that
    // is not fully understood stops here, before anything is read or written (CWE-636, CWE-754, NIST SI-10).
    cli_options::check(args).map_err(|r| {
        (
            2u8,
            format!("{}\n{}", r.message, cli_options::help_lines(USAGE, r.command)),
        )
    })?;
    match args.first().map(|s| s.as_str()) {
        Some("detect") => cmd_detect(args),
        Some("probe") => cmd_probe(args),
        Some("probe-write") => cmd_probe_write(args),
        Some("wear") => cmd_wear(args),
        Some("plan") => cmd_plan(args),
        Some("bound") => cmd_bound(args),
        Some("guards") => cmd_guards(args),
        Some("pack") => cmd_pack(args),
        Some("ls") => cmd_ls(args),
        Some("verify") => cmd_verify(args),
        Some("key") => cmd_key(args),
        Some("sign") => cmd_sign(args),
        Some("cat") => cmd_cat(args),
        Some("gguf") => cmd_gguf(args),
        Some("convert") => cmd_convert(args),
        Some("lineage") => cmd_lineage(args),
        Some("share") => cmd_share(args),
        Some("model") => cmd_model(args),
        Some("nxm") => cmd_nxm(args),
        Some("decide-eval") => cmd_decide_eval(args),
        Some("escalate") => escalate_cmd(args),
        Some("safeguards") => safeguards_cmd(args),
        Some("explain") if args.iter().any(|a| a == "--table") => cmd_table_explain(args),
        Some(cmd @ ("compose" | "compose-batch" | "explain")) => cmd_compose(cmd, args),
        Some("import") => cmd_table_import(args),
        Some("export") => cmd_table_export(args),
        Some("table") => cmd_table(args),
        Some("view") => cmd_view(args),
        Some("sweep-slices") => cmd_sweep_slices(args),
        Some("compose-bench") => cmd_compose_bench(args),
        Some("route-calib") => cmd_route_calib(args),
        Some("route-bench") => cmd_route_bench(args),
        Some("mcp") => cmd_mcp(args),
        Some("db") => cmd_db(args),
        Some("body") => cmd_body(args),
        Some("code") => cmd_code(args),
        Some("notebook") if args.get(1).map(String::as_str) == Some("pick-role") => cmd_notebook_pick_role(args),
        Some("notebook") => run_notebook(args).map_err(|(c, m)| if c == 2 { usage(&m) } else { (c, m) }),
        Some("roles") => run_roles(args).map_err(|(c, m)| if c == 2 { usage(&m) } else { (c, m) }),
        Some("store") => cmd_store(args),
        Some("serve") => cmd_serve(args),
        Some("serve-audit") => cmd_serve_audit(args),
        Some("serve-tenants") => cmd_serve_tenants(args),
        Some("snapshot") => snapshot_cli(args),
        Some("replica") => cmd_replica(args),
        Some("branch") => branch_cmd(args),
        Some("lessons") => cmd_lessons(args),
        Some("tiers") => cmd_tiers(args),
        Some("engram") => cmd_engram(args),
        Some("catdb-bridge") => cmd_catdb_bridge(args),
        Some("tools") => cmd_tools(args),
        Some("bandwidth-plan") => cmd_bandwidth_plan(args),
        Some("rs84-selfcheck") => cmd_rs84_selfcheck(),
        Some("rs84-file") => cmd_rs84_file(args),
        Some("kv2-verify") => cmd_kv2_verify(),
        Some("physics-check") => cmd_physics_check(args),
        Some("topic-guard") => cmd_topic_guard(args),
        _ => Err(usage("unknown command")),
    }
}

/// Runs `nxdb detect` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_detect(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("detect needs a path"))?;
    let prof = storage::detect_class(Path::new(p));
    let traits = prof.fs_type.as_deref().map(storage::fs_traits);
    print(&serde_json::json!({ "profile": prof, "fs_traits": traits })).map_err(rt)
}

/// Runs `nxdb probe` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_probe(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("probe needs a file"))?;
    let mut lim = storage::ProbeLimits::default();
    // Bounds on operator flags keep the probe gentle on the drive.
    if let Some(mb) = num::<u64>(args, "--max-mb").map_err(|e| usage(&e))? {
        lim.max_seq_bytes = mb.clamp(1, 16_384) * 1024 * 1024;
    }
    if let Some(n) = num::<u32>(args, "--max-reads").map_err(|e| usage(&e))? {
        lim.max_random_reads = n.clamp(1, 100_000);
    }
    if let Some(s) = num::<u64>(args, "--max-secs").map_err(|e| usage(&e))? {
        lim.max_time = Duration::from_secs(s.clamp(1, 600));
    }
    let base = storage::detect_class(Path::new(p));
    let r = storage::probe_reads(Path::new(p), lim).map_err(|e| rt(format!("probe failed: {e}")))?;
    let prof = storage::profile_from_probe(base, &r);
    print(&serde_json::json!({ "profile": prof, "probe": r })).map_err(rt)
}

/// Runs `nxdb probe-write` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_probe_write(args: &[String]) -> Result<(), (u8, String)> {
    let p = args
        .get(1)
        .ok_or_else(|| usage("probe-write needs a new scratch file path"))?;
    // SECURITY: a name starting with '-' is almost always a mistyped flag; the probe writes and wears the
    // drive, so refuse instead of guessing (CWE-20, CWE-88). Use ./-name for such a file.
    if p.starts_with('-') {
        return Err(usage(
            "probe-write: the scratch file name must not start with '-' (use ./NAME)",
        ));
    }
    // Bounded operator flags (CWE-20, CWE-400): the probe wears the drive, so the caps are small.
    let bounded = |name: &str, default: u64, lo: u64, hi: u64| -> Result<u64, (u8, String)> {
        match num::<u64>(args, name).map_err(|e| usage(&e))? {
            None => Ok(default),
            Some(v) if (lo..=hi).contains(&v) => Ok(v),
            Some(_) => Err(usage(&format!("{name} must be in {lo}..={hi}"))),
        }
    };
    let lim = write_probe::WriteProbeLimits {
        max_bytes: bounded("--max-mib", 16, 1, 64)? << 20,
        appends: bounded("--appends", 32, 0, u64::from(write_probe::MAX_APPENDS))? as u32,
        max_time: Duration::from_secs(bounded("--max-secs", 10, 1, 60)?),
    };
    let planned = lim.max_bytes + u64::from(lim.appends) * write_probe::APPEND_BYTES as u64;
    let mut charge = wear_begin(args, Path::new(p), planned)?;
    let dir = Path::new(p)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let prof = storage::detect_class(dir);
    let r = write_probe::probe_writes(Path::new(p), lim).map_err(|e| {
        // The probe's own writes are not counted one by one, so a probe that failed stays charged as planned.
        if let Some(c) = &mut charge {
            c.open = false;
        }
        rt(format!("write probe failed: {e}"))
    })?;
    let wear = charge.as_ref().map(|c| c.decision.clone());
    wear_end(charge, r.bytes_total);
    print(&serde_json::json!({ "profile": prof, "write_probe": r, "wear": wear })).map_err(rt)
}

/// Runs `nxdb wear` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_wear(args: &[String]) -> Result<(), (u8, String)> {
    let ledger = args.get(2).ok_or_else(|| usage("wear needs a ledger file"))?;
    let target = args.get(3).ok_or_else(|| usage("wear needs a path on the drive"))?;
    let prof = storage::detect_class(Path::new(target));
    let drive = wear::DriveRef::of(&prof, Path::new(target));
    let (key, cap) = (drive.key.clone(), drive.capacity_bytes);
    match args.get(1).map(String::as_str) {
        Some("status") => {
            // Read-only: the ledger is loaded but not written; an unknown drive shows the defaults it would get.
            let mut l = wear::Ledger::load(Path::new(ledger)).map_err(|e| rt(format!("wear ledger: {e}")))?;
            // Shown merged (in memory only; the next write saves the merge): a ledger from before
            // physical-disk keys keeps its rating and today's bytes under the new key.
            let existed = l.drives.contains_key(&key);
            let migrated = l.adopt_legacy(&drive, legacy_volume_disk);
            let known = existed || !migrated.is_empty();
            let d = l.drive_mut(&key, prof.class, cap).clone();
            let today = wear::utc_day(wear::now_ms());
            let used = d.days.get(&today).copied().unwrap_or_default();
            let os_written = prof.device.as_deref().and_then(storage::os_bytes_written);
            let uptime = storage::uptime_secs();
            let os_per_day = os_written.zip(uptime).map(|(b, s)| b as f64 / s * 86_400.0);
            print(&serde_json::json!({
                "drive": key, "in_ledger": known, "migrated_from": migrated,
                "profile": prof, "capacity_bytes": d.capacity_bytes,
                "rating": d.rating, "share_pct": d.share_pct,
                "rated_bytes_per_day": d.rating.as_ref().map(wear::Rating::daily_bytes),
                "budget_bytes_per_day": d.budget(), "today": today, "used_today": used,
                "left_today": d.budget().map(|b| b.saturating_sub(used.total())),
                "days": d.days,
                "os": {"bytes_written_since_boot": os_written, "uptime_s": uptime,
                       "bytes_per_day_since_boot": os_per_day}
            }))
            .map_err(rt)
        }
        Some("set") => {
            let f = |name: &str, lo: f64, hi: f64| -> Result<Option<f64>, (u8, String)> {
                match num::<f64>(args, name).map_err(|e| usage(&e))? {
                    None => Ok(None),
                    Some(v) if v.is_finite() && (lo..=hi).contains(&v) => Ok(Some(v)),
                    Some(_) => Err(usage(&format!("{name} must be in {lo}..={hi}"))),
                }
            };
            let endurance = f("--endurance-tb", 0.001, 1e6)?;
            let years = f("--over-years", 0.1, 50.0)?;
            let share = f("--share-pct", 0.1, 100.0)?;
            if endurance.is_some() != years.is_some() {
                return Err(usage("--endurance-tb and --over-years go together"));
            }
            if endurance.is_none() && share.is_none() {
                return Err(usage("wear set needs --endurance-tb with --over-years, or --share-pct"));
            }
            let d = wear::with_ledger(Path::new(ledger), |l| {
                // Fold this disk's legacy drive-letter entries first, so their bytes are kept (NXDB-PC-8).
                for k in l.adopt_legacy(&drive, legacy_volume_disk) {
                    eprintln!("nxdb: wear ledger: moved entry {k} to {key} (same physical disk)");
                }
                let d = l.drive_mut(&key, prof.class, cap);
                if let (Some(e), Some(y)) = (endurance, years) {
                    d.rating = Some(wear::Rating {
                        endurance_tb: e,
                        over_years: y,
                        source: wear::RatingSource::Operator,
                        basis: "set by the operator (drive datasheet)".to_string(),
                    });
                }
                if let Some(s) = share {
                    d.share_pct = s;
                }
                d.clone()
            })
            .map_err(|e| rt(format!("wear ledger: {e}")))?;
            print(
                &serde_json::json!({"drive": key, "rating": d.rating, "share_pct": d.share_pct,
                                     "budget_bytes_per_day": d.budget()}),
            )
            .map_err(rt)
        }
        _ => Err(usage("wear needs status or set")),
    }
}

/// Runs `nxdb plan` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_plan(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("plan needs an input file"))?;
    let input: placement::PlacementInput =
        serde_json::from_str(&read_json_file(p).map_err(rt)?).map_err(|e| rt(format!("invalid input: {e}")))?;
    let plan = placement::plan(&input).map_err(|e| rt(e.to_string()))?;
    print(&plan).map_err(rt)
}

/// Runs `nxdb bound` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_bound(args: &[String]) -> Result<(), (u8, String)> {
    let bpp = num::<f64>(args, "--bpp").map_err(|e| usage(&e))?;

    let m = flag(args, "--model").ok_or_else(|| usage("bound needs --model"))?;
    let model = match feasibility::model_preset(m, bpp.unwrap_or(0.5625)) {
        Some(x) => x,
        // A model file holds its own bytes_per_param; a --bpp beside it changed nothing, without a word.
        None if bpp.is_some() => {
            return Err(usage(
                "--bpp works only with the built-in models deepseek-v3 and twil-8b; for a model file change \
                         bytes_per_param in the file and leave --bpp out",
            ))
        }
        None => serde_json::from_str(&read_json_file(m).map_err(rt)?).map_err(|e| rt(format!("invalid model: {e}")))?,
    };
    let h = flag(args, "--machine").ok_or_else(|| usage("bound needs --machine"))?;
    let hw = match feasibility::machine_preset(h) {
        Some(x) => x,
        None => {
            serde_json::from_str(&read_json_file(h).map_err(rt)?).map_err(|e| rt(format!("invalid machine: {e}")))?
        }
    };
    let cache = match num::<f64>(args, "--hit").map_err(|e| usage(&e))? {
        Some(x) => feasibility::CacheModel::Measured(x),
        None => feasibility::CacheModel::Uniform,
    };
    // --tokens-per-pass: batch size / accepted speculative length /
    // diffusion-LM tokens per step; range-checked inside bound_with.
    let tpp = num::<f64>(args, "--tokens-per-pass")
        .map_err(|e| usage(&e))?
        .unwrap_or(1.0);
    if !(tpp.is_finite() && (1.0..=feasibility::MAX_TOKENS_PER_PASS).contains(&tpp)) {
        return Err(usage("--tokens-per-pass must be within 1..=64"));
    }
    let b = feasibility::bound_with(&model, &hw, cache, tpp).map_err(rt)?;
    match num::<f64>(args, "--tokens").map_err(|e| usage(&e))? {
        Some(t) if t.is_finite() && t > 0.0 => print(&serde_json::json!({
            "bound": b,
            "tokens": t,
            "best_case_seconds_for_tokens": t * b.best_case_s_per_token,
        }))
        .map_err(rt),
        Some(_) => Err(usage("--tokens must be > 0")),
        None => print(&b).map_err(rt),
    }
}

/// Runs `nxdb guards` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_guards(args: &[String]) -> Result<(), (u8, String)> {
    let sub = args.get(1).map(|s| s.as_str());
    let file = args.get(2).ok_or_else(|| usage("guards needs a guards.json"))?;
    let mut reg = guards::Registry::new();
    let n = reg.load_json(&read_json_file(file).map_err(rt)?).map_err(rt)?;
    match sub {
        Some("check") => {
            let list: Vec<_> = reg
                .list()
                .into_iter()
                .map(|(g, on)| serde_json::json!({"id": g.id, "lock": g.lock, "on": on}))
                .collect();
            print(&serde_json::json!({"loaded": n, "guards": list})).map_err(rt)
        }
        Some("eval") => {
            let ip = args.get(3).ok_or_else(|| usage("guards eval needs an input file"))?;
            let mut input: guards::GuardInput = serde_json::from_str(&read_json_file(ip).map_err(rt)?)
                .map_err(|e| rt(format!("invalid input: {e}")))?;
            // NXDB-9c: scores from a `nexus-runtime guard` verdict (first non-empty line); only
            // `qwen3guard/*` keys are accepted, so a verdict never stands in for a locked guard's score.
            if let Some(vf) = flag(args, "--verdict") {
                let text = read_json_file(vf).map_err(rt)?;
                let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
                input
                    .classifier_scores
                    .extend(guards::verdict_scores(line).map_err(rt)?);
            }
            print(&reg.evaluate(&input)).map_err(rt)
        }
        _ => Err(usage("guards needs check or eval")),
    }
}

/// Opens a sheet, a view or a table file for a `nxdb table` command.
fn table_open(args: &[String], at: usize) -> Result<nxdb::table::view::View, (u8, String)> {
    let p = args
        .get(at)
        .ok_or_else(|| usage("name a sheet (.nxs) or a table file"))?;
    let opt = nxdb::table::view::Options {
        no_cache: args.iter().any(|a| a == "--no-cache"),
        verify: args.iter().any(|a| a == "--verify"),
    };
    nxdb::table::context::load(Path::new(p), opt).map_err(rt)
}

/// The sheet format must be named, so that another format can be added without a guess.
fn needs_nxs(args: &[String]) -> Result<(), (u8, String)> {
    if args.iter().any(|a| a == "--nxs") {
        return Ok(());
    }
    Err(usage("say the format: --nxs"))
}

/// Runs `nxdb import --nxs`: a sheet becomes a table file with its calculated columns (OMS-D1, OMS-D4).
#[inline(never)]
fn cmd_table_import(args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::table::{calc, context, file, sheet};
    needs_nxs(args)?;
    let (Some(from), Some(to)) = (args.get(1), args.get(2)) else {
        return Err(usage("import needs a sheet and the name of the new table file"));
    };
    let text = read_text_capped(from, sheet::MAX_FILE).map_err(rt)?;
    let b = sheet::Book::parse(&text).map_err(|d| rt(sheet::diag_text(from, &d)))?;
    if context::is_view(&b) {
        return Err(rt(format!(
            "{from} is a view: its rows stay in their own file, and nxdb keeps a copy by itself"
        )));
    }
    let c = calc::calculate(&b).map_err(rt)?;
    let charge = wear_begin(args, Path::new(to), (text.len() as u64).saturating_mul(4) + (1 << 20))?;
    let saved = file::save(&b, &c, Path::new(to), &[], false).map_err(rt)?;
    wear_end(charge, file_len(Path::new(to)));
    let mut faults = c.faults(&b);
    let errors = faults.len();
    faults.truncate(20);
    print(&serde_json::json!({
        "table": saved, "byte_identical": b.to_nxs() == text, "errors": errors, "first_errors": faults,
    }))
    .map_err(rt)
}

/// Runs `nxdb export --nxs`: the sheet of a table file, as text for review and editing (OMS-D4).
#[inline(never)]
fn cmd_table_export(args: &[String]) -> Result<(), (u8, String)> {
    use std::io::Write;
    needs_nxs(args)?;
    let from = args.get(1).ok_or_else(|| usage("export needs a table file"))?;
    let t = nxdb::table::file::TableFile::open(Path::new(from)).map_err(rt)?;
    let text = t.book.to_nxs();
    match args.get(2).filter(|a| !a.starts_with("--") && *a != "-") {
        Some(to) => {
            // SECURITY: a new file only, so an export never replaces somebody's work (CWE-367, CWE-59).
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(to)
                .map_err(|e| rt(format!("cannot create {to}: {}", e.kind())))?;
            f.write_all(text.as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(|e| rt(format!("cannot write {to}: {}", e.kind())))
        }
        None => say(&text).map(|_| ()).map_err(rt),
    }
}

/// Runs `nxdb explain --table`: the cells a value was made from, step by step (OMS-D6).
#[inline(never)]
fn cmd_table_explain(args: &[String]) -> Result<(), (u8, String)> {
    let cell = args
        .get(2)
        .ok_or_else(|| usage("explain --table needs a cell such as Runs.Rate[3]"))?;
    let depth = bounded_flag(args, "--depth", 8, 1, 8)? as usize;
    let t = table_open(args, 1)?;
    print(&nxdb::table::calc::trace(&t.book, &t.calc, cell, depth).map_err(rt)?).map_err(rt)
}

/// Runs `nxdb table show | check | eval`.
#[inline(never)]
fn cmd_table(args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::table::{calc, file::TableFile};
    let sub = args.get(1).map(String::as_str);
    if !matches!(sub, Some("show" | "check" | "eval")) {
        return Err(usage("table needs show, check or eval"));
    }
    let t = table_open(args, 2)?;
    let b = &t.book;
    match sub {
        Some("show") => {
            let rows = match flag(args, "--rows") {
                None => 0..100,
                Some(r) => {
                    let ends = r
                        .split_once("..")
                        .and_then(|(a, z)| Some((a.parse().ok()?, z.parse().ok()?)));
                    let (a, z) = ends.ok_or_else(|| usage("--rows must be FROM..TO, for example 100..200"))?;
                    a..z
                }
            };
            let only = match flag(args, "--sheet") {
                Some(n) => Some(b.sheet(n).ok_or_else(|| rt("no sheet has this name".to_string()))?),
                None => None,
            };
            let (from, to): (usize, usize) = (rows.start, rows.end);
            for (si, s) in b
                .sheets
                .iter()
                .enumerate()
                .filter(|(si, _)| only.is_none_or(|o| o == *si))
            {
                if !say(&format!(
                    "sheet {}\n\n{}\n",
                    s.name,
                    calc::print_sheet(b, &t.calc, si, from..to)
                ))
                .map_err(rt)?
                {
                    break; // nobody reads any more
                }
                if s.rows > to {
                    eprintln!("nxdb: {}: rows {from} to {to} of {} (see --rows)", s.name, s.rows);
                }
            }
            Ok(())
        }
        Some("eval") => {
            let f = args.get(3).ok_or_else(|| usage("table eval needs a formula"))?;
            match calc::eval(b, &t.calc, f).map_err(rt)? {
                nxdb::table::sheet::Value::Error(e) => Err(rt(e.to_string())),
                v => {
                    say(&format!("{}\n", calc::show(&v))).map_err(rt)?;
                    Ok(())
                }
            }
        }
        _ => {
            // Stored values are calculated again and compared, so a changed or old file does not pass (CWE-354).
            let stored = nxdb::table::file::open_any(Path::new(&args[2])).map_err(rt)?.1;
            let checked = match stored {
                Some(mut f) => Some(TableFile::check(&mut f).map_err(rt)?),
                None => None,
            };
            table_report(&t, serde_json::json!({ "stored_values_checked": checked }))
        }
    }
}

/// Prints what is wrong in a table; exit 1 when something is.
fn table_report(t: &nxdb::table::view::View, mut more: serde_json::Value) -> Result<(), (u8, String)> {
    let mut faults = t.calc.faults(&t.book);
    let (errors, drift) = (faults.len(), t.drift.len());
    faults.truncate(100);
    let sheets: Vec<_> = t
        .book
        .sheets
        .iter()
        .map(|s| serde_json::json!({ "name": s.name, "rows": s.rows, "columns": s.cols.len() }))
        .collect();
    let lines: Vec<String> = t.drift.iter().take(100).map(|d| d.to_string()).collect();
    more["ok"] = (errors + drift == 0).into();
    more["sheets"] = sheets.into();
    more["errors"] = errors.into();
    more["first_errors"] = serde_json::json!(faults);
    more["rounded"] = t.calc.rounded().into();
    more["drift"] = lines.into();
    print(&more).map_err(rt)?;
    if errors + drift > 0 {
        return Err((
            1,
            format!("{errors} errors, {drift} differences between the view and its rows"),
        ));
    }
    Ok(())
}

/// Runs `nxdb view new | check` (OMS-D2).
#[inline(never)]
fn cmd_view(args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::table::view;
    use std::io::Write;
    match args.get(1).map(String::as_str) {
        Some("new") => {
            let (Some(rows), Some(to)) = (args.get(2), args.get(3)) else {
                return Err(usage("view new needs a row file and the name of the new view"));
            };
            let folder = |p: &str| {
                let d = Path::new(p).parent().filter(|d| !d.as_os_str().is_empty());
                d.unwrap_or(Path::new(".")).canonicalize().ok()
            };
            // SECURITY: a view reads only its own folder (CWE-22), so it has to be made there.
            if folder(rows).is_none() || folder(rows) != folder(to) {
                return Err(usage("put the view into the folder of its row file"));
            }
            let text = view::describe(Path::new(rows), flag(args, "--sheet").unwrap_or("Rows")).map_err(rt)?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(to)
                .map_err(|e| rt(format!("cannot create {to}: {}", e.kind())))?;
            f.write_all(text.as_bytes())
                .map_err(|e| rt(format!("cannot write {to}: {}", e.kind())))?;
            say(&text).map_err(rt)?;
            Ok(())
        }
        Some("check") => {
            let t0 = std::time::Instant::now();
            let t = table_open(args, 2)?;
            if !nxdb::table::context::is_view(&t.book) {
                return Err(rt("this sheet names no row file: see `nxdb table check`".to_string()));
            }
            let ms = (t0.elapsed().as_secs_f64() * 1e4).round() / 10.0;
            table_report(
                &t,
                serde_json::json!({ "cached": t.cached, "cache_error": t.cache_error, "ms": ms }),
            )
        }
        _ => Err(usage("view needs new or check")),
    }
}

/// Runs `nxdb pack` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_pack(args: &[String]) -> Result<(), (u8, String)> {
    let out = args.get(1).ok_or_else(|| usage("pack needs an output path"))?;
    // Collect every `--seg KIND NAME FILE` triple.
    let mut segs = Vec::new();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--seg" => {
                let t = args
                    .get(i + 1..i + 4)
                    .ok_or_else(|| usage("--seg needs KIND NAME FILE"))?;
                let kind = kind_of(&t[0]).ok_or_else(|| usage("unknown segment kind"))?;
                segs.push((kind, t[1].clone(), t[2].clone()));
                i += 4;
            }
            "--chunk-kb" | "--wear-ledger" => i += 2,
            "--enforce-wear" => i += 1,
            _ => return Err(usage("unexpected pack argument")),
        }
    }
    if segs.is_empty() {
        return Err(usage("pack needs at least one --seg"));
    }
    let cb = chunk_flag(args)
        .map_err(|e| usage(&e))?
        .unwrap_or(nxdb::partition::DEFAULT_CHUNK);
    let mut total = 0u64;
    for (_, _, f) in &segs {
        total = total.saturating_add(std::fs::metadata(f).map_err(|_| rt(format!("cannot read {f}")))?.len());
    }
    let reserve = (65_536 + (total / cb + segs.len() as u64) * 70 + segs.len() as u64 * 1024)
        .min(nxdb::partition::MAX_MANIFEST_BYTES);
    let charge = wear_begin(args, Path::new(out), total.saturating_add(reserve))?;
    let mut w = PartitionWriter::create(Path::new(out), cb, reserve).map_err(|e| rt(e.to_string()))?;
    for (kind, name, f) in &segs {
        let mut file = std::fs::File::open(f).map_err(|_| rt(format!("cannot read {f}")))?;
        let len = file.metadata().map_err(|_| rt(format!("cannot read {f}")))?.len();
        w.add_segment(name, *kind, Default::default(), &mut file, len)
            .map_err(|e| rt(e.to_string()))?;
    }
    let m = w.finish().map_err(|e| rt(e.to_string()))?;
    wear_end(charge, file_len(Path::new(out)));
    print(&serde_json::json!({"root": m.root, "segments": m.segments.len(), "chunk_bytes": m.chunk_bytes})).map_err(rt)
}

/// Runs `nxdb ls` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_ls(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("ls needs a partition"))?;
    let r = PartitionReader::open(Path::new(p)).map_err(|e| rt(e.to_string()))?;
    let m = r.manifest();
    let with_chunks = args.iter().any(|a| a == "--chunks");
    let segs: Vec<_> = m
        .segments
        .iter()
        .map(|s| {
            let mut v = serde_json::json!({
                "name": s.name, "kind": s.kind, "offset": s.offset, "length": s.length,
                "chunk_count": s.chunks.len(), "root": s.root, "attrs": s.attrs,
            });
            if with_chunks {
                v["chunks"] = serde_json::json!(s.chunks);
            }
            v
        })
        .collect();
    print(&serde_json::json!({
        "format": m.format, "chunk_bytes": m.chunk_bytes, "root": m.root, "attrs": m.attrs,
        "file_len": r.file_len(), "segments": segs,
    }))
    .map_err(rt)
}

/// Runs `nxdb verify` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_verify(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("verify needs a partition"))?;
    const TRUST: [&str; 5] = ["--trust", "--trust-file", "--revoke", "--revoke-file", "--rotation"];
    // With --sig: check who signed it first (deny by default: at least one trusted key is required).
    let signed = match flag(args, "--sig") {
        // SECURITY: who is trusted means nothing without the signature to check, so asking for one without
        // the other is refused instead of answered with "ok" (CWE-347).
        None if args.iter().any(|a| TRUST.contains(&a.as_str())) => {
            return Err(usage(&format!(
                "{} need --sig FILE: without the signature file nobody's key is checked (`nxdb sign` writes it, by default to {})",
                TRUST.join(", "),
                sign::default_sig_path(Path::new(p)).display()
            )))
        }
        None => None,
        Some(sp) => {
            let mut trusted =
                sign::parse_trusted(flags_all(args, "--trust")).map_err(|e| usage(&e.to_string()))?;
            if let Some(tf) = flag(args, "--trust-file") {
                trusted.extend(sign::read_trust_file(Path::new(tf)).map_err(|e| rt(e.to_string()))?);
            }
            if trusted.is_empty() {
                return Err(usage("--sig needs --trust HEX or --trust-file FILE"));
            }
            // Revocation (NXDB-10c): a key listed here is refused even if it is also trusted, so a compromised
            // key can be dropped everywhere at once (NIST SP 800-57 §8.3.5). Optional; empty = no revocation.
            let mut revoked =
                sign::parse_revoked(flags_all(args, "--revoke")).map_err(|e| usage(&e.to_string()))?;
            if let Some(rf) = flag(args, "--revoke-file") {
                revoked.extend(sign::read_revocation_file(Path::new(rf)).map_err(|e| rt(e.to_string()))?);
            }
            let s = sign::read_signature(Path::new(sp)).map_err(|e| rt(e.to_string()))?;
            // Key rotation statements (`key rotate`): each moves trust from a trusted key to its successor
            // and retires the old key for signatures dated after the rotation.
            let mut set = nxdb::key_rotation::TrustSet::new(trusted, revoked);
            let mut rots = Vec::new();
            for rf in flags_all(args, "--rotation") {
                rots.push(nxdb::key_rotation::read_rotation(Path::new(rf)).map_err(|e| rt(e.to_string()))?);
            }
            set.apply(&rots, sign::now_ms()).map_err(|e| rt(e.to_string()))?;
            Some(
                nxdb::key_rotation::verify_with_trust(Path::new(p), &s, &set, sign::now_ms())
                    .map_err(|e| rt(e.to_string()))?,
            )
        }
    };
    let mut r = PartitionReader::open(Path::new(p)).map_err(|e| rt(e.to_string()))?;
    let (n, bytes) = r.verify_all().map_err(|e| rt(e.to_string()))?;
    // SECURITY: re-check the root after the full read, so the signed root is the root of the bytes just read.
    if let Some(v) = &signed {
        if v.partition_root != r.manifest().root {
            return Err(rt("signature check failed: root_mismatch".into()));
        }
    }
    // `signature_checked` says plainly what "ok" covers: the bytes match the file's own root; who made the
    // file is only checked with --sig.
    let mut out = serde_json::json!({"ok": true, "root": r.manifest().root, "segments": n, "bytes": bytes,
        "signature_checked": signed.is_some()});
    match signed {
        Some(v) => out["signature"] = serde_json::json!(v),
        None => out["not_checked"] = serde_json::json!(["who made it: pass --sig FILE --trust HEX"]),
    }
    print(&out).map_err(rt)
}

/// Runs `nxdb key` commands (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_key(args: &[String]) -> Result<(), (u8, String)> {
    if args.get(1).map(String::as_str) == Some("rotate") {
        // Key rotation: new key replaces the old one (old destroyed); the statement signed by both goes to a NEW
        // file that verifiers pass with `verify --rotation`. Prints public keys only (CWE-522).
        let dir = args
            .get(2)
            .ok_or_else(|| usage("key rotate needs a key folder and --out FILE"))?;
        let out = flag(args, "--out").ok_or_else(|| usage("key rotate needs --out FILE"))?;
        let r = nxdb::key_rotation::rotate(Path::new(dir), Path::new(out), sign::now_ms())
            .map_err(|e| rt(e.to_string()))?;
        print(
            &serde_json::json!({"statement": out, "old_public_key": r.old_public_key,
        "new_public_key": r.new_public_key, "rotated_at_ms": r.rotated_at_ms}),
        )
        .map_err(rt)
    } else {
        // Prints only the PUBLIC key; the private key never leaves the key file (CWE-522).
        let dir = args.get(1).ok_or_else(|| usage("key needs a key folder"))?;
        let (k, created) = sign::load_or_create_key(Path::new(dir)).map_err(|e| rt(e.to_string()))?;
        print(&serde_json::json!({"public_key": sign::public_key_hex(&k), "created": created})).map_err(rt)
    }
}

/// Runs `nxdb sign` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_sign(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("sign needs a partition"))?;
    let kd = flag(args, "--key-dir").ok_or_else(|| usage("sign needs --key-dir"))?;
    let label = flag(args, "--label").unwrap_or("");
    if !sign::valid_label(label) {
        return Err(usage("--label: up to 128 of letters, digits, space and ._:-@/"));
    }
    let out = flag(args, "--out")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| sign::default_sig_path(Path::new(p)));
    let (k, _) = sign::load_or_create_key(Path::new(kd)).map_err(|e| rt(e.to_string()))?;
    let s = sign::sign_partition(Path::new(p), &k, label, sign::now_ms(), &out).map_err(|e| rt(e.to_string()))?;
    print(&serde_json::json!({"signature_file": out.display().to_string(), "signature": s})).map_err(rt)
}

/// Runs `nxdb cat` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_cat(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("cat needs a partition"))?;
    let seg = args.get(2).ok_or_else(|| usage("cat needs a segment name"))?;
    let mut r = PartitionReader::open(Path::new(p)).map_err(|e| rt(e.to_string()))?;
    let offset = num::<u64>(args, "--offset").map_err(|e| usage(&e))?;
    let len = num::<u64>(args, "--len").map_err(|e| usage(&e))?;
    if offset.is_some() && len.is_none() {
        return Err(usage("--offset needs --len"));
    }
    let mut copy = |out: &mut dyn std::io::Write| -> Result<(), PartitionError> {
        match len {
            None => r.copy_segment(seg, out).map(|_| ()),
            Some(l) => Ok(out.write_all(&r.read_range(seg, offset.unwrap_or(0), l, MAX_CAT_RANGE)?)?),
        }
    };
    match flag(args, "--out") {
        // SECURITY: only a new file, and only once every byte passed its check: a damaged segment leaves no
        // file that looks like a good one (CWE-367, CWE-459, NIST SI-7).
        Some(o) if std::fs::symlink_metadata(o).is_ok() => Err(rt(format!("cannot create {o} (it must not exist)"))),
        Some(o) => partition::write_new_with(Path::new(o), |f| copy(f)).map_err(|e| {
            let advice = match e {
                PartitionError::Integrity(_) => ": restore the partition from a copy or fetch it again",
                _ => "",
            };
            rt(format!("{e}; {o} was not written{advice}"))
        }),
        None => {
            let mut out = std::io::stdout().lock();
            match copy(&mut out).and_then(|()| Ok(std::io::Write::flush(&mut out)?)) {
                // The reader took what it wanted (`| head`).
                Err(PartitionError::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                r => r.map_err(|e| rt(format!("{e}; the output up to here is not the whole segment"))),
            }
        }
    }
}

/// Runs `nxdb gguf` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_gguf(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(|s| s.as_str()) {
        Some("info") => {
            let p = args.get(2).ok_or_else(|| usage("gguf info needs a file"))?;
            let l = gguf::read_layout(Path::new(p)).map_err(|e| rt(e.to_string()))?;
            let mut by_type = std::collections::BTreeMap::<u32, (u64, u64)>::new();
            for t in &l.tensors {
                let e = by_type.entry(t.ggml_type).or_default();
                e.0 += 1;
                e.1 += t.bytes.unwrap_or(0);
            }
            let mut v = serde_json::json!({
                "version": l.version, "kv_count": l.kv_count, "alignment": l.alignment,
                "data_start": l.data_start, "file_len": l.file_len, "architecture": l.architecture,
                "tensor_count": l.tensors.len(),
                "by_ggml_type": by_type.iter().map(|(t, (n, b))| serde_json::json!({"ggml_type": t, "tensors": n, "bytes": b})).collect::<Vec<_>>(),
            });
            if args.iter().any(|a| a == "--tensors") {
                v["tensors"] = serde_json::json!(l.tensors);
            }
            print(&v).map_err(rt)
        }
        Some("import") => {
            let src = args.get(2).ok_or_else(|| usage("gguf import needs a GGUF file"))?;
            let dst = args.get(3).ok_or_else(|| usage("gguf import needs an output path"))?;
            let cb = chunk_flag(args).map_err(|e| usage(&e))?.unwrap_or(0);
            // Planned: the model plus headers, manifest and alignment (settled to the real size after).
            let n = file_len(Path::new(src));
            let charge = wear_begin(args, Path::new(dst), n.saturating_add(n / 100).saturating_add(16 << 20))?;
            let rep = gguf::import_gguf(Path::new(src), Path::new(dst), cb).map_err(|e| rt(e.to_string()))?;
            wear_end(charge, file_len(Path::new(dst)));
            print(&rep).map_err(rt)
        }
        Some("export") => {
            let src = args.get(2).ok_or_else(|| usage("gguf export needs a partition"))?;
            let dst = args.get(3).ok_or_else(|| usage("gguf export needs an output path"))?;
            let charge = wear_begin(args, Path::new(dst), file_len(Path::new(src)))?;
            let rep = gguf::export_gguf(Path::new(src), Path::new(dst)).map_err(|e| rt(e.to_string()))?;
            wear_end(charge, file_len(Path::new(dst)));
            print(&rep).map_err(rt)
        }
        _ => Err(usage("gguf needs info, import or export")),
    }
}

/// Runs `nxdb convert` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_convert(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(|s| s.as_str()) {
        // Any public model file in, byte-identical file out. Format is detected from the bytes; the file is never
        // parsed as code, unpickled or executed. Paths are operator input; the model file is untrusted.
        Some("detect") => {
            let p = args
                .get(2)
                .ok_or_else(|| usage("convert detect needs a file or folder"))?;
            let path = Path::new(p);
            let meta = std::fs::symlink_metadata(path).map_err(|e| rt(e.to_string()))?;
            let fmt = if meta.is_dir() {
                formats::Format::Folder
            } else {
                let mut head = vec![0u8; 64];
                let n = std::fs::File::open(path)
                    .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
                    .map_err(|e| rt(e.to_string()))?;
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                formats::detect(&head[..n], name)
            };
            print(&serde_json::json!({"format": fmt.name()})).map_err(rt)
        }
        Some("import") => {
            let src = args.get(2).ok_or_else(|| usage("convert import needs a model file"))?;
            let dst = args
                .get(3)
                .ok_or_else(|| usage("convert import needs an output path"))?;
            let n = file_len(Path::new(src));
            let charge = wear_begin(args, Path::new(dst), n.saturating_add(n / 100).saturating_add(16 << 20))?;
            let rep = formats::import_any(Path::new(src), Path::new(dst)).map_err(|e| rt(e.to_string()))?;
            wear_end(charge, file_len(Path::new(dst)));
            print(&rep).map_err(rt)
        }
        Some("export") => {
            let src = args.get(2).ok_or_else(|| usage("convert export needs a partition"))?;
            let dst = args
                .get(3)
                .ok_or_else(|| usage("convert export needs an output path"))?;
            let charge = wear_begin(args, Path::new(dst), file_len(Path::new(src)))?;
            let rep = formats::export_any(Path::new(src), Path::new(dst)).map_err(|e| rt(e.to_string()))?;
            wear_end(charge, file_len(Path::new(dst)));
            print(&rep).map_err(rt)
        }
        Some("tensor") => {
            let src = args.get(2).ok_or_else(|| usage("convert tensor needs a partition"))?;
            let name = args.get(3).ok_or_else(|| usage("convert tensor needs a tensor name"))?;
            let b = formats::read_tensor(Path::new(src), name, MAX_CAT_RANGE).map_err(|e| rt(e.to_string()))?;
            let mut out = std::io::stdout().lock();
            match std::io::Write::write_all(&mut out, &b).and_then(|()| std::io::Write::flush(&mut out)) {
                // A reader that closed the pipe took what it wanted.
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(rt("write failed".into())),
                _ => Ok(()),
            }
        }
        _ => Err(usage("convert needs detect, import, export or tensor")),
    }
}

/// Runs `nxdb share` (NXDB-62): keep several model files in one store, each identical tensor once.
#[inline(never)]
fn cmd_share(args: &[String]) -> Result<(), (u8, String)> {
    // SECURITY: paths are operator input; model files are untrusted and read by the bounded GGUF / safetensors
    // parsers, model ids are allow-listed (CWE-20, CWE-117), and no existing file is overwritten.
    let word = |i: usize, what: &str| args.get(i).map(String::as_str).ok_or_else(|| usage(what));
    let sub = word(1, "share needs add, list, export or remove")?;
    let root = Path::new(word(2, "share needs a store folder")?);
    // Only `add` may create a store: a mistyped folder must not look like an empty one.
    if sub != "add" && !root.join("index.json").is_file() {
        return Err(rt("no shared store in that folder".into()));
    }
    let id = || -> Result<&str, (u8, String)> {
        let id = word(3, "share needs a model id")?;
        let ok = (1..=128).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
        ok.then_some(id)
            .ok_or_else(|| usage("a model id is 1 to 128 of A-Z a-z 0-9 . _ : -"))
    };
    let mut store = nxdb::sharing::SharedStore::open(root).map_err(rt)?;
    match sub {
        "add" => {
            let model = id()?;
            let file = Path::new(word(4, "share add needs a model file")?);
            print(&store.add_file(model, file).map_err(rt)?).map_err(rt)
        }
        "list" => print(&store.summary()).map_err(rt),
        "export" => {
            let model = id()?;
            let dest = Path::new(word(4, "share export needs a new file path")?);
            let bytes = store.export_file(model, dest).map_err(rt)?;
            print(&serde_json::json!({ "model_id": model, "bytes": bytes, "verified": true })).map_err(rt)
        }
        "remove" => print(&store.remove_model(id()?).map_err(rt)?).map_err(rt),
        _ => Err(usage("share needs add, list, export or remove")),
    }
}

/// Runs `nxdb lineage` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_lineage(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-47 / NXDB-49: build a model from other model folders by reference (depth grow, linear merge),
    // rebuild it as one GGUF, or show its lineage record. Paths are operator input; every source folder is
    // untrusted and root-checked by the lineage module (NIST SI-7); growth caps apply (CWE-400).
    let dest = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage("lineage needs a subcommand and a model folder"))?;
    let sources: Vec<&Path> = flags_all(args, "--source").into_iter().map(Path::new).collect();
    if sources.len() > 8 {
        return Err(usage("at most 8 --source folders"));
    }
    let caps = nxdb::growth_caps::GrowthCaps {
        max_parameters: num::<u64>(args, "--max-parameters").map_err(|e| usage(&e))?,
        max_storage_bytes: num::<u64>(args, "--max-storage-bytes").map_err(|e| usage(&e))?,
        min_free_disk_bytes: num::<u64>(args, "--min-free-bytes")
            .map_err(|e| usage(&e))?
            .unwrap_or(nxdb::growth_caps::GrowthCaps::default().min_free_disk_bytes),
    };
    let lim = nxdb::lineage::Limits {
        caps: &caps,
        existing_bytes: 0,
        free_override: None,
    };
    match args.get(1).map(String::as_str) {
        Some("merge") => {
            let mut weights = Vec::new();
            for w in flags_all(args, "--weight") {
                weights.push(w.parse::<f64>().map_err(|_| usage("--weight must be a number"))?);
            }
            let opts = nxdb::lineage::MergeOptions {
                soft_metadata: args.iter().any(|a| a == "--soft-metadata"),
                recipe_only: args.iter().any(|a| a == "--recipe-only"),
            };
            let rep = nxdb::lineage::merge_linear_with(&sources, &weights, dest, &lim, &opts).map_err(rt)?;
            print(&rep).map_err(rt)
        }
        Some("grow") => {
            // `--seg SOURCE:FROM:TO` (repeatable, output order): layers [FROM, TO) of source SOURCE.
            let mut segs = Vec::new();
            for s in flags_all(args, "--seg") {
                let p: Vec<&str> = s.split(':').collect();
                let n = |i: usize| p.get(i).and_then(|x| x.parse::<u32>().ok());
                match (p.len(), n(0), n(1), n(2)) {
                    (3, Some(a), Some(f), Some(t)) => segs.push(nxdb::lineage::DepthSeg {
                        source: a as usize,
                        from: f,
                        to: t,
                    }),
                    _ => return Err(usage("--seg needs SOURCE:FROM:TO")),
                }
            }
            let rep = nxdb::lineage::grow_depth(&sources, &segs, dest, &lim).map_err(rt)?;
            print(&rep).map_err(rt)
        }
        Some("export") => {
            let out = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("lineage export needs a new GGUF path"))?;
            let (m, _) = nxdb::lineage::open_composed(dest, &sources).map_err(rt)?;
            let rep = m.export_gguf(out).map_err(rt)?;
            // SECURITY: the rebuild must be the bytes the build recorded (NIST SI-7).
            if rep.bytes != m.schema.source.bytes || rep.sha256 != m.schema.source.sha256 {
                let _ = std::fs::remove_file(out);
                return Err(rt("the rebuilt GGUF differs from the recorded SHA-256".into()));
            }
            print(&rep).map_err(rt)
        }
        Some("show") => {
            // Without the sources only the record is read; `sources_checked` says so.
            let l = nxdb::lineage::read_lineage(dest).map_err(rt)?;
            match (sources.is_empty(), l.recipe_only) {
                (true, _) => {}
                (false, true) => nxdb::lineage::check_sources(&l, &sources).map_err(rt)?,
                (false, false) => drop(nxdb::lineage::open_composed(dest, &sources).map_err(rt)?),
            }
            let out = serde_json::json!({
                "lineage": l,
                "output_sha256": l.output_sha256,
                "results": l.results,
                "evidence_comparison": l.evaluate_evidence(),
                "sources_checked": !sources.is_empty(),
            });
            print(&out).map_err(rt)
        }
        Some("evidence") => {
            // NXDB-73: results that `nexus-bench evidence` verified, for the output or one of its sources.
            use nxdb::lineage_evidence::{MAX_LINE, MAX_RESULTS};
            let file = flag(args, "--file").ok_or_else(|| usage("lineage evidence needs --file LINES"))?;
            // SECURITY: read with a cap (CWE-400).
            let lines = read_text_capped(file, MAX_RESULTS * (MAX_LINE + 2)).map_err(rt)?;
            let (l, taken) = nxdb::lineage::attach_results(dest, &lines, flag(args, "--subject")).map_err(rt)?;
            let out = serde_json::json!({
                "taken": taken,
                "results": l.results,
                "evidence_comparison": l.evaluate_evidence(),
            });
            print(&out).map_err(rt)
        }
        Some("kinship") => {
            let dir_b = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("lineage kinship needs two model folders: <dir-a> <dir-b>"))?;
            let rep = nxdb::lineage::kinship_folders(dest, dir_b).map_err(rt)?;
            print(&rep).map_err(rt)
        }
        Some("materialize") => {
            let out_dir = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("lineage materialize needs <recipe-dir> <new-dir> --source DIR ..."))?;
            let rep = nxdb::lineage::materialize_recipe(dest, &sources, out_dir, &lim).map_err(rt)?;
            print(&rep).map_err(rt)
        }
        _ => Err(usage(
            "lineage needs merge, materialize, grow, export, show, evidence or kinship",
        )),
    }
}

/// Runs `nxdb model` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_model(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-60a: native model schema. A GGUF is converted into keyed records (schema, metadata, one partition
    // per block, per-expert segments, row tables) and rebuilt byte for byte. Paths are operator input; the
    // GGUF and the model folder are untrusted and checked by the model module (caps, allow-lists, hashes).
    let d = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage("model needs a subcommand and a path"))?;
    match args.get(1).map(String::as_str) {
        Some("import") => {
            let dst = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("model import needs a new folder"))?;
            // Planned: the weights plus manifests, chunk hashes and alignment (settled to the real size).
            let n = file_len(d);
            let charge = wear_begin(args, dst, n.saturating_add(n / 100).saturating_add(16 << 20))?;
            let rep = model::import_gguf(d, dst).map_err(rt)?;
            wear_end(charge, model_bytes(dst));
            print(&rep).map_err(rt)
        }
        Some("export") => {
            let dst = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("model export needs a new GGUF path"))?;
            let m = model::Model::open(d).map_err(rt)?;
            let charge = wear_begin(args, dst, m.schema.source.bytes)?;
            let rep = m.export_gguf(dst).map_err(rt)?;
            wear_end(charge, file_len(dst));
            print(&rep).map_err(rt)
        }
        Some("verify") => {
            // Rebuilds the source in a hashing sink (writes nothing) and proves it byte-identical.
            let m = model::Model::open(d).map_err(rt)?;
            print(&m.verify_rebuild().map_err(rt)?).map_err(rt)
        }
        Some("vocab") => {
            let m = model::Model::open(d).map_err(rt)?;
            print(&m.vocab()).map_err(rt)
        }
        Some("template") => {
            let m = model::Model::open(d).map_err(rt)?;
            print(&m.template()).map_err(rt)
        }
        Some("show") => {
            let m = model::Model::open(d).map_err(rt)?;
            let s = &m.schema;
            let mut kinds = std::collections::BTreeMap::<&str, (u64, u64)>::new();
            let mut types = std::collections::BTreeMap::<u32, (u64, u64)>::new();
            for t in &s.tensors {
                let k = kinds.entry(t.kind.as_str()).or_default();
                k.0 += 1;
                k.1 += t.bytes;
                let e = types.entry(t.ggml_type).or_default();
                e.0 += 1;
                e.1 += t.bytes;
            }
            let mut v = serde_json::json!({
                "format": s.format, "family": s.family, "layers": s.layers, "model_root": m.root,
                "source": {"format": s.source.format, "version": s.source.version, "bytes": s.source.bytes,
                    "sha256": s.source.sha256, "alignment": s.source.alignment},
                "tensors": s.tensors.len(),
                "by_kind": kinds.iter().map(|(k, (n, b))| serde_json::json!({"kind": k, "tensors": n, "bytes": b})).collect::<Vec<_>>(),
                "by_ggml_type": types.iter().map(|(t, (n, b))| serde_json::json!({"ggml_type": t, "tensors": n, "bytes": b})).collect::<Vec<_>>(),
                "expert_tensors": s.tensors.iter().filter(|t| t.experts.is_some()).count(),
                "row_tables": s.tensors.iter().filter(|t| t.kind == "rows")
                    .map(|t| serde_json::json!({"name": t.name, "rows": t.dims.last(), "row_bytes": t.bytes / t.dims.last().copied().unwrap_or(1).max(1)}))
                    .collect::<Vec<_>>(),
                "metadata_keys": m.metadata.len(),
            });
            if args.iter().any(|a| a == "--tensors") {
                v["tensor_list"] = serde_json::to_value(&s.tensors).map_err(|e| rt(e.to_string()))?;
            }
            if args.iter().any(|a| a == "--metadata") {
                v["metadata"] = serde_json::Value::Array(
                    m.metadata
                        .iter()
                        .map(|kv| serde_json::json!({"key": kv.key, "type": kv.ty, "value": model::display_value(kv)}))
                        .collect(),
                );
            }
            print(&v).map_err(rt)
        }
        Some("row") => {
            let table = args.get(3).ok_or_else(|| usage("model row needs a table name"))?;
            let rows: Vec<u64> = args[4..]
                .iter()
                .take_while(|a| !a.starts_with("--"))
                .map(|a| a.parse::<u64>().map_err(|_| usage("rows are whole numbers")))
                .collect::<Result<_, _>>()?;
            if rows.is_empty() || rows.len() > 1024 {
                return Err(usage("model row needs 1..=1024 row numbers"));
            }
            let t0 = std::time::Instant::now();
            let m = model::Model::open(d).map_err(rt)?;
            let open_ms = t0.elapsed().as_secs_f64() * 1e3;
            let t1 = std::time::Instant::now();
            let mut tab = m.row_table(table).map_err(rt)?;
            let table_open_ms = t1.elapsed().as_secs_f64() * 1e3;
            let mut reads = Vec::with_capacity(rows.len());
            for r in rows {
                let t2 = std::time::Instant::now();
                let b = tab.read(r).map_err(rt)?;
                let micros = t2.elapsed().as_secs_f64() * 1e6;
                // SECURITY: only the row's hash and size are printed, never the weights.
                reads.push(serde_json::json!({"row": r, "bytes": b.len(),
                    "sha256": model::sha256_hex(&b), "micros": micros}));
            }
            print(
                &serde_json::json!({"table": table, "rows": tab.rows, "row_bytes": tab.row_bytes,
                "model_open_ms": open_ms, "table_open_ms": table_open_ms, "reads": reads}),
            )
            .map_err(rt)
        }
        _ => Err(usage("model subcommands: import, export, verify, show, row")),
    }
}

/// Runs `nxdb nxm` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_nxm(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-44: model folders as declared components of a `.nxm` v2.1 composite. Paths and ids are operator
    // input; the `.nxm` file is untrusted and read by the strict reader (nxm_interop).
    use nxdb::nxm_interop::{pack_folders, FolderInput, Limits, NxmFile};
    match args.get(1).map(String::as_str) {
        Some("pack") => {
            let uuid = args
                .get(2)
                .ok_or_else(|| usage("nxm pack <uuid> <out.nxm> <id=folder>..."))?;
            let out = args.get(3).ok_or_else(|| usage("nxm pack needs a new .nxm path"))?;
            let mut inputs = Vec::new();
            for a in &args[4.min(args.len())..] {
                let (id, f) = a.split_once('=').ok_or_else(|| usage("components are id=folder"))?;
                inputs.push(FolderInput {
                    id: id.into(),
                    name: id.into(),
                    folder: PathBuf::from(f),
                });
            }
            let r = pack_folders(&inputs, uuid, Path::new(out), &Limits::default()).map_err(rt)?;
            print(
                &serde_json::json!({"file_bytes": r.file_bytes, "blobs": r.blobs, "members": r.members,
                "payload_bytes": r.payload_bytes, "identity_root": r.identity_root, "components": r.components}),
            )
            .map_err(rt)
        }
        Some("verify") => {
            let p = args.get(2).ok_or_else(|| usage("nxm verify needs a .nxm file"))?;
            let n = NxmFile::open(Path::new(p), &Limits::default()).map_err(rt)?;
            n.verify().map_err(rt)?;
            print(&serde_json::json!({"ok": true, "file_bytes": n.file_bytes, "identity_root": n.identity_root,
                "components": n.components.iter().map(|c| serde_json::json!({"id": c.id, "folder_root": c.folder_root, "members": c.members.len()})).collect::<Vec<_>>()}))
            .map_err(rt)
        }
        Some("unpack") => {
            let p = args
                .get(2)
                .ok_or_else(|| usage("nxm unpack <file> <id> <new folder>"))?;
            let id = args.get(3).ok_or_else(|| usage("nxm unpack needs a component id"))?;
            let dst = args.get(4).ok_or_else(|| usage("nxm unpack needs a new folder"))?;
            let n = NxmFile::open(Path::new(p), &Limits::default()).map_err(rt)?;
            let root = n.unpack_component(id, Path::new(dst)).map_err(rt)?;
            print(&serde_json::json!({"ok": true, "folder_root": root})).map_err(rt)
        }
        _ => Err(usage("nxm subcommands: pack, verify, unpack")),
    }
}

/// Runs `nxdb decide-eval` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_decide_eval(args: &[String]) -> Result<(), (u8, String)> {
    let p = args.get(1).ok_or_else(|| usage("decide-eval needs a JSONL file"))?;
    let (records, bad_lines) = decision::parse_jsonl(&read_json_file(p).map_err(rt)?);
    let rep = decision::evaluate(&records);
    print(&serde_json::json!({"report": rep, "unparsed_lines": bad_lines})).map_err(rt)
}

/// Runs `nxdb compose`, `compose-batch`, and `explain` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_compose(cmd: &str, args: &[String]) -> Result<(), (u8, String)> {
    {
        // NXDB-6: read-only; question text is untrusted and only used for routing and ranking. NXDB-40a:
        // `explain` takes the same flags and question forms and prints why the question got its context.
        let dir = args
            .get(1)
            .ok_or_else(|| usage(&format!("{cmd} needs a store folder")))?;
        let what = if cmd == "compose-batch" {
            "a questions file"
        } else {
            "a question"
        };
        let q = args.get(2).ok_or_else(|| usage(&format!("{cmd} needs {what}")))?;
        let mut cfg = compose::ComposeCfg::default();
        let n = |name: &str, dflt: usize| -> Result<usize, (u8, String)> {
            Ok(num::<usize>(args, name).map_err(|e| usage(&e))?.unwrap_or(dflt))
        };
        cfg.budget_tokens = n("--budget", cfg.budget_tokens)?;
        cfg.max_partitions = n("--partitions", cfg.max_partitions)?;
        cfg.per_leaf = n("--per-leaf", cfg.per_leaf)?;
        cfg.max_chunks = n("--chunks", cfg.max_chunks)?;
        cfg.k = n("--k", cfg.k)?;
        cfg.max_sketch = n("--max-sketch", cfg.max_sketch)?;
        cfg.sketch_stop = n("--sketch-stop", cfg.sketch_stop)?;
        cfg.span_reads = n("--span-reads", cfg.span_reads)?;
        if let Some(v) = flag(args, "--min-overlap") {
            cfg.min_overlap = v.parse().map_err(|_| usage("--min-overlap must be a number 0..=1"))?;
        }
        cfg.scoring = match flag(args, "--scoring") {
            None | Some("bm25") => compose::Scoring::Bm25,
            Some("read-order") => compose::Scoring::ReadOrder,
            Some(_) => return Err(usage("--scoring must be bm25 or read-order")),
        };
        cfg.compress = !args.iter().any(|a| a == "--no-compress");
        cfg.dedupe = args.iter().any(|a| a == "--dedupe");
        cfg.validate().map_err(|e| usage(&e))?;
        let ram = num::<u64>(args, "--sketch-ram-mb")
            .map_err(|e| usage(&e))?
            .unwrap_or(store::DEFAULT_SKETCH_RAM_MB);
        // One question: one-shot sliced use by default; a batch amortises the RAM load (auto).
        let mode = if cmd != "compose-batch" {
            sliced_flag_or(args, sliced::SlicedUse::OneShot)?
        } else {
            sliced_flag(args)?
        };
        let mut st = store::Store::open_with(Path::new(dir), ram, mode).map_err(rt)?;
        count_uses(args, &mut st);
        if cmd == "compose-batch" {
            // One `{"id", "question"}` per line (64 MiB / 100,000 lines / 64 KiB per line); one JSON line out
            // per question: the rendered context, its sources and costs, or an error.
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct BatchQ {
                id: String,
                question: String,
            }
            let qs: Vec<BatchQ> = router::read_lines(Path::new(q)).map_err(rt)?;
            let mut failed = 0;
            for bq in qs {
                // SECURITY: ids are echoed, so they are allow-listed (CWE-117).
                let id_ok = (1..=128).contains(&bq.id.len())
                    && bq.id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
                if !id_ok {
                    return Err(rt("question ids must be 1..=128 of [A-Za-z0-9._:-]".into()));
                }
                let line = match compose::compose(&st, &bq.question, &cfg) {
                    Ok(c) => serde_json::json!({"id": bq.id, "render": compose::render(&c), "path": c.path,
                    "tokens": c.tokens, "partitions_read": c.partitions_read,
                    "partitions_unreadable": c.partitions_unreadable, "bytes_read": c.bytes_read,
                    "sources": c.chunks.iter().map(|ch| &ch.source).collect::<Vec<_>>(),
                    "compose_ms": c.compose_ms}),
                    Err(e) => {
                        failed += 1;
                        serde_json::json!({"id": bq.id, "error": e})
                    }
                };
                if !say(&format!("{line}\n")).map_err(rt)? {
                    // Nobody reads the rest.
                    break;
                }
            }
            write_uses(&st);
            return not_all(&[(failed, "questions got an error instead of a context")]);
        }
        // NXDB-39: `-` reads the question from stdin (at most 64 KiB of UTF-8), so a caller such as the NEXUS
        // runtime never puts a chat prompt on the command line, where other local users could read it from the
        // process list (CWE-214).
        if args.iter().any(|a| a == "--chat") && args.iter().any(|a| a == "--render") {
            // One output form per call, so a caller never gets a format it did not ask for.
            return Err(usage("compose takes --render or --chat, not both"));
        }
        if cmd == "explain" && args.iter().any(|a| a == "--chat" || a == "--render") {
            return Err(usage("explain prints its own JSON; it takes no --render or --chat"));
        }
        let stdin_q;
        let q: &str = if q == "-" {
            stdin_q = read_text_capped("-", MAX_QUESTION_BYTES).map_err(|e| usage(&e))?;
            &stdin_q
        } else {
            q
        };
        if cmd == "explain" {
            // NXDB-40a: sources and numbers only, never passage text (safe to log beside a chat; CWE-532).
            print(&explain::explain(&st, q, &cfg).map_err(rt)?).map_err(rt)?;
            write_uses(&st);
            return Ok(());
        }
        let c = compose::compose(&st, q, &cfg).map_err(rt)?;
        if args.iter().any(|a| a == "--chat") {
            // NXDB-39: one JSON object for a chat hook: the rendered context (texts and labels neutralised by
            // `render`) and the sources its `[n]` markers name.
            print(&chat_answer(&c)).map_err(rt)?;
        } else if args.iter().any(|a| a == "--render") {
            say(&compose::render(&c)).map_err(rt)?;
            // Correctness: the text alone cannot show that a part of the store was not looked at (CWE-754); the two JSON
            // forms carry this number.
            if c.partitions_unreadable > 0 {
                eprintln!(
                    "nxdb: warning: {} partition files could not be read, so what they hold is missing in this \
                     context; `nxdb verify` checks a file, `nxdb store tiers DIR verify` the warm and archived ones",
                    c.partitions_unreadable
                );
            }
        } else {
            print(&c).map_err(rt)?;
        }
        write_uses(&st);
        Ok(())
    }
    // NXDB-46 runtime hook: `nxdb sweep-slices STORE QUESTION|- [--max-docs N] [--max-bytes N]` prints the store's
    // documents as sweep slices, best partition first (read-only; text is untrusted data for the caller).
}

/// Runs `nxdb sweep-slices` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_sweep_slices(args: &[String]) -> Result<(), (u8, String)> {
    let dir = args.get(1).ok_or_else(|| usage("sweep-slices needs a store folder"))?;
    let q = args
        .get(2)
        .ok_or_else(|| usage("sweep-slices needs a question (- reads stdin)"))?;
    let stdin_q;
    let q: &str = if q == "-" {
        stdin_q = read_text_capped("-", MAX_QUESTION_BYTES).map_err(|e| usage(&e))?;
        &stdin_q
    } else {
        q
    };
    let max_docs = num::<usize>(args, "--max-docs")
        .map_err(|e| usage(&e))?
        .unwrap_or(2000)
        .min(100_000);
    let max_bytes = num::<u64>(args, "--max-bytes")
        .map_err(|e| usage(&e))?
        .unwrap_or(8 << 20)
        .min(64 << 20);
    let mut st = store::Store::open_with(Path::new(dir), store::DEFAULT_SKETCH_RAM_MB, sliced::SlicedUse::OneShot)
        .map_err(rt)?;
    count_uses(args, &mut st);
    let ex = st.sweep_export(q, max_docs, max_bytes).map_err(rt)?;
    let slices: Vec<_> = ex
        .docs
        .iter()
        .map(|(id, text)| serde_json::json!({"id": id, "text": text}))
        .collect();
    print(
        &serde_json::json!({"slices": slices, "partitions_read": ex.partitions_read,
        "truncated": ex.truncated, "unreadable": ex.unreadable}),
    )
    .map_err(rt)?;
    write_uses(&st);
    Ok(())
}

/// Runs `nxdb compose-bench` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_compose_bench(args: &[String]) -> Result<(), (u8, String)> {
    let sd = flag(args, "--store").ok_or_else(|| usage("compose-bench needs --store"))?;
    let dd = flag(args, "--dir").ok_or_else(|| usage("compose-bench needs --dir"))?;
    let nq = num::<usize>(args, "--queries").map_err(|e| usage(&e))?.unwrap_or(200);
    if !(1..=100_000).contains(&nq) {
        return Err(usage("--queries must be 1..=100000"));
    }
    let budget = num::<usize>(args, "--budget").map_err(|e| usage(&e))?.unwrap_or(1024);
    let st = store::Store::open(Path::new(sd), store::DEFAULT_SKETCH_RAM_MB).map_err(rt)?;
    let rows = compose::bench(&st, Path::new(dd), nq, budget).map_err(rt)?;
    print(&serde_json::json!({"queries_per_set": nq, "budget_tokens": budget, "rows": rows})).map_err(rt)
}

/// Runs `nxdb route-calib` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_route_calib(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-27b experiment: temperature-scaled adaptive top-p vs flat top-k at equal reads (read-only).
    let dir = flag(args, "--dir").ok_or_else(|| usage("route-calib needs --dir"))?;
    let index = match flag(args, "--store") {
        Some(st) => {
            store::Store::open(Path::new(st), store::DEFAULT_SKETCH_RAM_MB)
                .map_err(rt)?
                .index
        }
        None => {
            router::Index::build_with(&Path::new(dir).join("corpus.jsonl"), router::DEFAULT_SKETCH_BITS).map_err(rt)?
        }
    };
    print(&router::calib_bench(&index, Path::new(dir)).map_err(rt)?).map_err(rt)
}

/// Runs `nxdb route-bench` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_route_bench(args: &[String]) -> Result<(), (u8, String)> {
    // Read-only benchmark over a folder made by scripts/bench/prepare_dbpedia.py.
    let d = flag(args, "--dir").ok_or_else(|| usage("route-bench needs --dir"))?;
    // SECURITY: allow-listed range; bigger sketches only cost RAM, but keep it bounded (CWE-400).
    let bits = match num::<u32>(args, "--sketch-bits").map_err(|e| usage(&e))? {
        None => router::DEFAULT_SKETCH_BITS,
        Some(b) if (1..=32).contains(&b) => b,
        Some(_) => return Err(usage("--sketch-bits must be in 1..=32")),
    };
    // --store: route with the index loaded from a store's partition files (NXDB-5b parity check).
    let rep = match flag(args, "--store") {
        None => router::bench(Path::new(d), bits).map_err(rt)?,
        Some(sd) => {
            let st = store::Store::open(Path::new(sd), store::DEFAULT_SKETCH_RAM_MB).map_err(rt)?;
            router::bench_index(&st.index, Path::new(d), bits, st.open_seconds).map_err(rt)?
        }
    };
    print(&rep).map_err(rt)
}

/// Runs `nxdb mcp` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_mcp(args: &[String]) -> Result<(), (u8, String)> {
    // The operator fixes every resource here; the model can only name them (deny by default).
    let ram = match num::<u64>(args, "--sketch-ram-mb").map_err(|e| usage(&e))? {
        None => store::DEFAULT_SKETCH_RAM_MB,
        Some(v) if v <= 1 << 20 => v,
        Some(_) => return Err(usage("--sketch-ram-mb must be in 0..=1048576")),
    };
    // NXDB-18: optional shared partition cache per store (MiB, 0 = off), kept for the whole session so
    // repeated tool calls reuse verified, parsed partitions.
    let cache_mb = match num::<u64>(args, "--cache-mb").map_err(|e| usage(&e))? {
        None => 0,
        Some(v) if v <= 1 << 20 => v,
        Some(_) => return Err(usage("--cache-mb must be in 0..=1048576")),
    };
    let specs = flags_all(args, "--store");
    if specs.len() > 64 {
        return Err(usage("at most 64 --store flags"));
    }
    let mut stores = std::collections::BTreeMap::new();
    for spec in specs {
        let (name, dir) = spec.split_once('=').ok_or_else(|| usage("--store needs NAME=DIR"))?;
        if !mcp::valid_store_name(name) {
            return Err(usage("store names: 1..32 of a-z, 0-9, _ and -"));
        }
        // Several stores can be named, so the message says which one it is about.
        let mut st = store::Store::open_with(Path::new(dir), ram, sliced_flag(args)?)
            .map_err(|e| rt(format!("--store {name}={dir}: {e}")))?;
        st.set_cache_mb(cache_mb);
        count_uses(args, &mut st);
        stores.insert(name.to_string(), st);
    }
    let mut trusted = sign::parse_trusted(flags_all(args, "--trust")).map_err(|e| usage(&e.to_string()))?;
    if let Some(tf) = flag(args, "--trust-file") {
        trusted.extend(sign::read_trust_file(Path::new(tf)).map_err(|e| rt(e.to_string()))?);
    }
    let mut reg = guards::Registry::new();
    if let Some(g) = flag(args, "--guards") {
        reg.load_json(&read_json_file(g).map_err(rt)?).map_err(rt)?;
    }
    // NXDB-58.4: body tools. The operator names the body folder and the code root; write tools (and the
    // body's writer lock) only with --allow-write (deny by default, OWASP LLM06).
    let allow_write = args.iter().any(|a| a == "--allow-write");
    if flag(args, "--code-index").is_some() && flag(args, "--code-root").is_none() {
        return Err(usage("--code-index needs --code-root"));
    }
    let body_tools = nxdb::mcp_body::BodyTools::open(
        flag(args, "--body").map(Path::new),
        flag(args, "--code-root").map(Path::new),
        flag(args, "--code-index").map(Path::new),
        allow_write,
    )
    // `mcp` takes several folders, so the message says which option it is about.
    .map_err(|e| match (flag(args, "--code-root"), flag(args, "--body")) {
        (Some(d), _) if e == "bad_root" => rt(no_folder("--code-root ", d)),
        (_, Some(d)) if e.starts_with("no nxdb body there") => rt(format!("--body {d}: {e}")),
        _ => rt(code_index_error(e, flag(args, "--code-index"))),
    })?
    // NXDB-58.17..58.31: store tools, each off unless the operator names it (deny by default, NIST CM-7).
    .with_stores(&nxdb::mcp_body::StoreOptions {
        stores: flag(args, "--stores")
            .map(|v| v.split(',').map(str::to_string).collect())
            .unwrap_or_default(),
        vault_key_dir: flag(args, "--vault-key-dir").map(PathBuf::from),
        journal_root: flag(args, "--journal-root").map(PathBuf::from),
        doctwin_root: flag(args, "--doctwin-root").map(PathBuf::from),
    })
    // A wrong --vault-key-dir for a body that already has fields, or a mistyped folder, says what to do instead of the
    // bare code. The journal answers `bad_root` for its folder, the document twin `bad_path`.
    .map_err(|e| {
        let folder = match &e[..] {
            "bad_root" => Some("--journal-root"),
            "bad_path" => Some("--doctwin-root"),
            _ => None,
        };
        match folder.and_then(|o| Some((o, flag(args, o)?))) {
            Some((o, d)) => rt(no_folder(&format!("{o} "), d)),
            None => rt(vault_key_error(e)),
        }
    })?;
    // Said in words here; the server still opens both folders itself and refuses what it cannot open.
    for option in ["--partitions", "--pack-inbox"] {
        if let Some(d) = flag(args, option).filter(|d| !Path::new(d).is_dir()) {
            return Err(rt(no_folder(&format!("{option} "), d)));
        }
    }
    let mut srv = mcp::Server::new(stores, flag(args, "--partitions").map(Path::new), trusted, reg)
        .map_err(rt)?
        .with_body(body_tools);
    // NXDB-55: experience memory tools (catdb lesson tool names) for one store folder named by the operator;
    // write tools only with --allow-write (deny by default, OWASP LLM06).
    if let Some(ld) = flag(args, "--lessons") {
        let mut lt = nxdb::mcp_lessons::LessonTools::open(Path::new(ld), allow_write, ram)
            .map_err(|e| rt(format!("--lessons {ld}: {e}")))?;
        if args.iter().any(|a| a == "--count-uses") {
            lt.count_uses();
        }
        srv = srv.with_lessons(lt);
    }
    // NXDB-52: store write tools only with --allow-store-write (separate from the body's --allow-write: least
    // privilege, NIST AC-6), at most --max-writes writes per session (CWE-400).
    let max_writes = match num::<u64>(args, "--max-writes").map_err(|e| usage(&e))? {
        None => mcp::DEFAULT_MAX_WRITES,
        Some(v) if (1..=mcp::MAX_MAX_WRITES).contains(&v) => v,
        Some(_) => return Err(usage("--max-writes must be in 1..=100000")),
    };
    if args.iter().any(|a| a == "--allow-store-write") {
        srv = srv.with_store_writes(max_writes);
    } else if flag(args, "--max-writes").is_some() {
        return Err(usage("--max-writes needs --allow-store-write"));
    }
    // NXDB-58.15: the runtime's swarm pack share hands received packs to this writer through one non-tool
    // method (`nxdb/pack_import`), off unless the operator names the inbox folder (NIST CM-7).
    if let Some(inbox) = flag(args, "--pack-inbox") {
        srv = srv.with_pack_inbox(Path::new(inbox)).map_err(|e| usage(&e))?;
    }
    mcp::serve(&srv, &mut std::io::stdin().lock(), &mut std::io::stdout().lock()).map_err(|e| rt(e.to_string()))
}

/// Runs `nxdb db` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_db(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-59: the database catalog, one root file over a database's split files (genesis, generations,
    // verify, chain log). Paths and names are checked by the catalog module (allow-lists, no links).
    let d = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage("db needs a subcommand and a database folder"))?;
    let gen_flag = || -> Result<Option<u64>, (u8, String)> { num::<u64>(args, "--generation").map_err(|e| usage(&e)) };
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let name = flag(args, "--name").ok_or_else(|| usage("db init needs --name NAME"))?;
            print(&catalog::init(d, name).map_err(rt)?).map_err(rt)
        }
        Some("commit") => {
            let mut add = Vec::new();
            for spec in flags_all(args, "--add") {
                let (n, p) = spec
                    .split_once('=')
                    .ok_or_else(|| usage("--add needs NAME=RELATIVE-PATH"))?;
                add.push((n.to_string(), p.to_string()));
            }
            let remove: Vec<String> = flags_all(args, "--remove").into_iter().map(str::to_string).collect();
            if add.len() + remove.len() > 4096 {
                return Err(usage("at most 4096 --add / --remove flags"));
            }
            print(&catalog::commit(d, &add, &remove).map_err(rt)?).map_err(rt)
        }
        Some("verify") => {
            let full = args.iter().any(|a| a == "--full");
            let v = catalog::verify(d, gen_flag()?, full).map_err(rt)?;
            print(&v).map_err(rt)?;
            if v.ok {
                Ok(())
            } else {
                Err(rt("files differ from the catalog".to_string()))
            }
        }
        Some("log") => {
            let last = match num::<usize>(args, "--last").map_err(|e| usage(&e))? {
                None => 20,
                Some(v) if v <= 100_000 => v,
                Some(_) => return Err(usage("--last must be in 0..=100000")),
            };
            let l = catalog::log(d, last).map_err(rt)?;
            print(&l).map_err(rt)?;
            if l.chain_ok && l.current_is_latest {
                Ok(())
            } else {
                Err(rt(
                    "the catalog chain is broken or catalog.nxdbp is not the newest generation".to_string(),
                ))
            }
        }
        Some("show") => {
            let (mut c, root) = catalog::load(d, gen_flag()?).map_err(rt)?;
            let files = args.iter().any(|a| a == "--files");
            let summary: Vec<serde_json::Value> = c
                .members
                .iter_mut()
                .map(|m| {
                    let bytes: u64 = m.files.iter().map(|f| f.bytes).sum();
                    let mut v = serde_json::json!({"name": m.name, "kind": m.kind, "path": m.path,
                        "router_root": m.router_root, "files": m.files.len(), "bytes": bytes});
                    if files {
                        v["file_list"] = serde_json::to_value(std::mem::take(&mut m.files)).unwrap_or_default();
                    }
                    v
                })
                .collect();
            print(&serde_json::json!({"database": c.database, "generation": c.generation,
                "catalog_root": root, "genesis_root": c.genesis_root, "prev_root": c.prev_root,
                "created_unix_ms": c.created_unix_ms, "members": summary}))
            .map_err(rt)
        }
        _ => Err(usage("db subcommands: init, commit, verify, log, show")),
    }
}

/// Dispatches `nxdb body` subcommands across isolated stack frames (`#[inline(never)]`).
#[inline(never)]
fn cmd_body(args: &[String]) -> Result<(), (u8, String)> {
    // NXDB-58.0..58.34: the embodied body spine (atlas, ledger, code edits, skills, competence, trails,
    // learned waits and done criteria in one hash-chained journal; explain reads across them).
    // Paths are operator input; the folder and every JSON input are untrusted and checked by the body
    // modules (caps, allow-lists, chain, faculty rules). Writes take the body's writer lock.
    let sub = args.get(1).map(String::as_str);
    let (sub, d) = if let Some(
        group @ ("task" | "skill" | "competence" | "trail" | "wait" | "done" | "journal" | "vault" | "saga" | "pack"
        | "witness" | "gap"),
    ) = sub
    {
        (
            args.get(2).map(|s| format!("{group} {s}")),
            args.get(3)
                .ok_or_else(|| usage(&format!("body {group} needs a subcommand and a body folder")))?,
        )
    } else {
        (
            sub.map(str::to_string),
            args.get(2)
                .ok_or_else(|| usage("body needs a subcommand and a body folder"))?,
        )
    };
    let d = Path::new(d);
    let sub = sub.as_deref().unwrap_or("");
    match sub {
        "init" | "status" | "verify" | "fold" | "trim" | "observe" | "record" | "a11y" | "label" | "plan" => {
            body_scene_cmd(args, sub, d)
        }
        "task add" | "task dep" | "task next" | "task start" | "task finish" | "task recover" | "task list"
        | "task checklist" => body_task_cmd(args, sub, d),
        "skill list" | "skill compile" | "skill suggest" | "skill export" | "skill import" | "skill forget"
        | "skill runs" | "skill step-done" => body_skill_cmd(args, sub, d),
        "gap list" | "gap note" | "gap reports" | "gap forget" | "competence assess" | "competence report"
        | "competence record" | "competence seed" => body_gap_competence_cmd(args, sub, d),
        "trail touch" | "trail end" | "trail recall" | "trail save" | "trail get" | "trail forget" | "wait observe"
        | "wait recommend" | "done register" | "done list" | "done check" => body_trail_wait_done_cmd(args, sub, d),
        "explain" | "history" | "fork" | "log" | "advert" => body_history_cmd(args, sub, d),
        "journal pending" | "journal approve" | "journal status" | "journal undo" | "vault put" | "vault list"
        | "vault forget" | "saga list" | "saga record" | "saga rollback" => body_journal_vault_saga_cmd(args, sub, d),
        "witness sign" | "witness attach" | "witness list" | "pack key" | "pack export" | "pack verify"
        | "pack import" => body_witness_pack_cmd(args, sub, d),
        _ => Err(usage(
            "body needs init, status, verify, fold, trim, observe, record, a11y, label, plan, explain, history, fork, log, \
             task add|dep|next|start|finish|recover|list|checklist or \
             skill list|compile|suggest|export|import|forget|runs|step-done, gap list|note|reports|forget, \
             competence assess|report|record|seed or \
             trail touch|end|recall|save|get|forget, wait observe|recommend, done register|list|check, \
             journal pending|status|approve|undo, vault put|list|forget, saga list|record|rollback, \
             pack key|export|verify|import, advert or witness sign|attach|list",
        )),
    }
}

/// Runs `nxdb body` scene, status, fold, and observation actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_scene_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    use nxdb::body_atlas::{Action, UiNode};
    match Some(sub) {
        Some("init") => {
            let b = Body::create(d).map_err(rt)?;
            print(&b.status().map_err(rt)?).map_err(rt)
        }
        Some("status") => print(&Body::open(d).map_err(rt)?.status().map_err(rt)?).map_err(rt),
        Some("verify") => {
            // SECURITY: records cut off the end show only against a head kept elsewhere (NIST AU-9).
            let head = head_flag(args)
                .map_err(|e| usage(&e))?
                .map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let r = Body::verify_with(d, head.as_deref()).map_err(rt)?;
            print(&r).map_err(rt)?;
            if r.head_found == Some(false) {
                let trimmed = match r.base_seq {
                    0 => "",
                    _ => " (or the head is older than the last `nxdb body trim`)",
                };
                return Err(rt(format!(
                    "the given head is not in this journal: records were cut off its end, or it was written \
                             anew{trimmed}; compare it with a backup"
                )));
            }
            Ok(())
        }
        Some("fold") | Some("trim") => {
            let mut b = Body::open_rw(d).map_err(rt)?;
            if Some(sub) == Some("trim") {
                // NXDB-58.33b: `--keep BYTES` keeps about that much recent history (0 or absent = none).
                let keep = bounded_flag(args, "--keep", 0, 0, 1 << 40)?;
                b.trim_keep(keep).map_err(rt)?;
            } else {
                b.fold().map_err(rt)?;
            }
            print(&b.status().map_err(rt)?).map_err(rt)
        }
        Some("observe") => {
            let app = flag(args, "--app").ok_or_else(|| usage("body observe needs --app"))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            let info = if let Some(f) = flag(args, "--tree") {
                // SECURITY: the tree file is capped before parsing (CWE-400) and checked by the atlas.
                let t: UiNode = serde_json::from_str(&read_json_file(f).map_err(rt)?)
                    .map_err(|_| rt("the tree is not a JSON accessibility tree".into()))?;
                b.observe_tree(app, &t).map_err(rt)?
            } else if let Some(f) = flag(args, "--frame") {
                let w = bounded_flag(args, "--width", 0, 9, 16_384)? as usize;
                let h = bounded_flag(args, "--height", 0, 8, 16_384)? as usize;
                let len = std::fs::metadata(f).map_err(|_| rt(format!("cannot read {f}")))?.len();
                if len > nxdb::body_atlas::MAX_FRAME_BYTES as u64 {
                    return Err(rt("the frame is larger than 16 MiB".into()));
                }
                let g = std::fs::read(f).map_err(|_| rt(format!("cannot read {f}")))?;
                b.observe_pixels(app, &g, w, h).map_err(rt)?
            } else {
                return Err(usage(
                    "body observe needs --tree FILE or --frame FILE --width W --height H",
                ));
            };
            print(&info).map_err(rt)
        }
        Some("record") => {
            let from = flag(args, "--from").ok_or_else(|| usage("body record needs --from"))?;
            let to = flag(args, "--to").ok_or_else(|| usage("body record needs --to"))?;
            let a = Action {
                kind: flag(args, "--kind")
                    .ok_or_else(|| usage("body record needs --kind"))?
                    .into(),
                target: flag(args, "--target").unwrap_or("").into(),
            };
            let ok = body_outcome(args)?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.record(from, &a, to, ok).map_err(rt)?;
            print(&b.atlas().map_err(rt)?.edge_counts(from, &a, to).map_err(rt)?).map_err(rt)
        }
        Some("a11y") => {
            // NXDB-58.W7 / ENW-30: read-only accessibility counts of one app (controls, unlabeled,
            // unreachable) from the stored per-screen counts: numbers and state ids only.
            let app = flag(args, "--app").ok_or_else(|| usage("body a11y needs --app"))?;
            print(&Body::open(d).map_err(rt)?.atlas().map_err(rt)?.a11y(app).map_err(rt)?).map_err(rt)
        }
        Some("label") => {
            let (id, label) = (body_pos(args, 3, "a state id")?, body_pos(args, 4, "a label")?);
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.label(id, label).map_err(rt)?;
            print(&b.atlas().map_err(rt)?.info(id, false)).map_err(rt)
        }
        Some("plan") => {
            let b = Body::open(d).map_err(rt)?;
            let from = flag(args, "--from").ok_or_else(|| usage("body plan needs --from"))?;
            let to = match (flag(args, "--to"), flag(args, "--to-label")) {
                (Some(t), None) => t.to_string(),
                (None, Some(l)) => {
                    let app = b
                        .atlas()
                        .map_err(rt)?
                        .app_of(from)
                        .ok_or_else(|| rt("unknown_state".into()))?;
                    b.atlas()
                        .map_err(rt)?
                        .find_label(app, l)
                        .ok_or_else(|| rt("unknown_label".into()))?
                }
                _ => return Err(usage("body plan needs --to ID or --to-label LABEL")),
            };
            let min = match flag(args, "--min-reliability") {
                None => nxdb::body_atlas::DEFAULT_MIN_RELIABILITY,
                Some(v) => v
                    .parse::<f64>()
                    .ok()
                    .filter(|x| (0.0..=1.0).contains(x))
                    .ok_or_else(|| usage("--min-reliability must be in 0..=1"))?,
            };
            print(&b.atlas().map_err(rt)?.plan(from, &to, min).map_err(rt)?).map_err(rt)
        }
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` task ledger actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_task_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("task add") => {
            let title = body_pos(args, 4, "a task title")?;
            let parent = num::<u64>(args, "--parent").map_err(|e| usage(&e))?;
            let max = bounded_flag(args, "--max-attempts", 3, 1, 20)? as u32;
            let mut b = Body::open_rw(d).map_err(rt)?;
            // NXDB-58.32: `--done-type` names registered done criteria; the task then finishes only with a
            // proof that meets them (checked by the body: allow-listed name, must be registered).
            let id = b
                .task_add_typed(parent, title, flag(args, "--check"), max, flag(args, "--done-type"))
                .map_err(rt)?;
            print(&b.ledger().map_err(rt)?.get(id).map_err(rt)?).map_err(rt)
        }
        Some("task dep") => {
            let (t, n) = (
                body_id_at(args, 4, "a task id")?,
                body_id_at(args, 5, "the id of the task it needs")?,
            );
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.task_dep(t, n).map_err(rt)?;
            print(&b.ledger().map_err(rt)?.get(t).map_err(rt)?).map_err(rt)
        }
        Some("task next") => {
            let n = bounded_flag(args, "--limit", 10, 1, 1000)? as usize;
            print(&Body::open(d).map_err(rt)?.ledger().map_err(rt)?.next_ready(n)).map_err(rt)
        }
        Some("task start") => {
            // The lease token is printed once: the worker needs it to finish the step. Only its hash is
            // stored, so the body files cannot finish the step for anyone else.
            let id = body_id_at(args, 4, "a task id")?;
            let ms = bounded_flag(args, "--lease-secs", nxdb::body_ledger::DEFAULT_LEASE_SECS, 1, 86_400)? * 1000;
            let mut b = Body::open_rw(d).map_err(rt)?;
            print(&b.task_start(id, ms).map_err(rt)?).map_err(rt)
        }
        Some("task finish") => {
            let id = body_id_at(args, 4, "a task id")?;
            let token = flag(args, "--token").ok_or_else(|| usage("body task finish needs --token"))?;
            let ok = body_outcome(args)?;
            if let Some(f) = flag(args, "--proof") {
                // NXDB-58.32: a checked finish. The proof is untrusted: size cap before reading (CWE-400),
                // then the body checks it against the task type's rules and keeps only the fields the rules
                // read. The result line is written by the body ("verified ..."), never taken from here.
                if !ok || flag(args, "--result").is_some() {
                    return Err(usage("--proof goes with --ok and without --result"));
                }
                let proof = read_small_json(f, "a proof file")?;
                let mut b = Body::open_rw(d).map_err(rt)?;
                let rep = b
                    .task_finish_checked(id, token, flag(args, "--task-type"), &proof)
                    .map_err(rt)?;
                let task = b.ledger().map_err(rt)?.get(id).map_err(rt)?;
                return print(&serde_json::json!({ "task": task, "check": rep })).map_err(rt);
            }
            if flag(args, "--task-type").is_some() {
                return Err(usage("--task-type goes with --proof"));
            }
            let mut b = Body::open_rw(d).map_err(rt)?;
            let t = b
                .task_finish(id, token, ok, flag(args, "--result").unwrap_or(""))
                .map_err(rt)?;
            print(&t).map_err(rt)
        }
        Some("task recover") => {
            let now = match flag(args, "--now") {
                None => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|t| t.as_millis() as u64)
                    .unwrap_or(0),
                Some(v) => store::parse_moment(v)
                    .ok_or_else(|| usage("--now must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?,
            };
            let mut b = Body::open_rw(d).map_err(rt)?;
            print(&serde_json::json!({ "recovered": b.task_recover(now).map_err(rt)? })).map_err(rt)
        }
        Some("task list") => print(&Body::open(d).map_err(rt)?.ledger().map_err(rt)?.list()).map_err(rt),
        Some("task checklist") => {
            let list = Body::open(d).map_err(rt)?.ledger().map_err(rt)?.render_checklist();
            say(&list).map(|_| ()).map_err(rt)
        }
        // NXDB-58.5: the skill library (EMB-5). Runs are agent work and stay on the MCP tools (skill_begin /
        // observe / abort); the CLI keeps the library itself: list, compile, suggest, export, import, forget, and what a
        // person has to say about a cut run: runs, step-done.
        // NXDB-69: `--intent WORD` (ENW-29 menu) narrows the list to skills tagged so.
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` skill compile and lookup actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_skill_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("skill list") => print(
            &Body::open(d)
                .map_err(rt)?
                .skills()
                .map_err(rt)?
                .list_by(flag(args, "--app"), flag(args, "--intent"))
                .map_err(rt)?,
        )
        .map_err(rt),
        Some("skill compile") => {
            let name = body_pos(args, 4, "a skill name")?;
            let from = flag(args, "--from").ok_or_else(|| usage("body skill compile needs --from"))?;
            let goal = flag(args, "--goal").ok_or_else(|| usage("body skill compile needs --goal"))?;
            let min = bounded_flag(args, "--min-successes", 3, 1, 1000)?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            // ENW-29: optional intent word from the remote-hands menu (checked by the body).
            let intent = flag(args, "--intent");
            let typing = nxdb::body_skills::Typing::parse(flag(args, "--typing"))
                .map_err(|_| usage("--typing is include or skip"))?;
            let made = b.skill_compile_with(name, from, goal, min, intent, typing).map_err(|e| match &e[..] {
                "typing_left_out" => rt("typing_left_out: on a screen of this route, text was typed that the route does \
                     not hold, because the screen stayed as it was or opened another one for a moment. Nothing was \
                     compiled. Add --typing include to make it part of the skill (each text gets a parameter; one that \
                     opened another screen cannot be part of it and is named in left_out), or --typing skip to leave it out"
                    .into()),
                _ => rt(e),
            })?;
            print(&made).map_err(rt)?;
            // The person may only look at the exit code: a skill that types less than was done here says so.
            let texts = made.left_out.iter().filter(|l| l.action.kind == "type");
            let names: Vec<String> = texts.map(|l| format!("{:?}", l.action.target)).collect();
            if !names.is_empty() {
                eprintln!(
                    "warning: the skill does not type into {}, although text was typed there, on the way or at its end: see left_out. \
                     Fill it in yourself at that point, or make two skills, one up to that screen and one from it",
                    names.join(", ")
                );
            }
            Ok(())
        }
        // Runs that were cut, with the step that they stand at: what `skill step-done` needs.
        Some("skill runs") => {
            let b = Body::open(d).map_err(rt)?;
            let skills = b.skills().map_err(rt)?;
            let row = |u: nxdb::body::UnfinishedRun| {
                let step = skills.get(&u.skill).and_then(|s| s.steps.get(u.index).cloned());
                let mut o = serde_json::json!(u);
                if let Some(s) = step {
                    o["action"] = serde_json::json!(s.action);
                    o["screen_stays"] = (s.expect_from == s.expect_to).into();
                }
                o
            };
            let runs = b.skill_unfinished().map_err(rt)?;
            print(&runs.into_iter().map(row).collect::<Vec<_>>()).map_err(rt)
        }
        // SECURITY (OWASP LLM06): a person's word, so it is a command and no tool for agents. The step number is asked
        // for, so that the same command given twice does not pass over the step after it.
        Some("skill step-done") => {
            let run = body_pos(args, 4, "a run id")?;
            let index = usize::try_from(body_id_at(args, 5, "the step's index")?)
                .map_err(|_| usage("the step's index is too large"))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            let left = b.skill_step_done(run, index).map_err(|e| match &e[..] {
                "run_moved" => rt(
                    "run_moved: this run does not wait at that step any more; nothing was changed. See \
                     nxdb body skill runs"
                        .into(),
                ),
                "screen_shows_it" => rt(
                    "screen_shows_it: this step leads to another screen, so the screen tells whether \
                     it was done; nothing was changed. Let the agent read the screen and go on (skill_resume)"
                        .into(),
                ),
                "unknown_run" => {
                    rt("unknown_run: there is no unfinished run with this id. See nxdb body skill runs".into())
                }
                _ => rt(e),
            })?;
            print(&match left {
                Some(u) => {
                    serde_json::json!({ "run": u.run, "skill": u.skill, "done": index, "next": u.index, "of": u.of })
                }
                None => serde_json::json!({ "run": run, "done": index, "finished": true }),
            })
            .map_err(rt)
        }
        Some("skill suggest") => {
            let app = flag(args, "--app").ok_or_else(|| usage("body skill suggest needs --app"))?;
            let min = bounded_flag(args, "--min-successes", 3, 1, 1000)?;
            let v: Vec<_> = Body::open(d)
                .map_err(rt)?
                .skill_suggest(app, min)
                .map_err(rt)?
                .into_iter()
                .map(|(f, t, n)| serde_json::json!({"from_label": f, "to_label": t, "steps": n}))
                .collect();
            print(&v).map_err(rt)
        }
        Some("skill export") => {
            let name = body_pos(args, 4, "a skill name")?;
            print(
                &Body::open(d)
                    .map_err(rt)?
                    .skills()
                    .map_err(rt)?
                    .export(name)
                    .map_err(rt)?,
            )
            .map_err(rt)
        }
        Some("skill import") => {
            // SECURITY: the export file is untrusted (it may come from another machine): size cap before
            // reading (CWE-400), then the body checks the digest, names, caps and that every state is known
            // to this atlas (CWE-20, CWE-345). `--peer` marks it as a peer skill that is never re-shared.
            let f = body_pos(args, 4, "an export file")?;
            let len = std::fs::metadata(f).map_err(|_| rt(format!("cannot read {f}")))?.len();
            if len > 1 << 20 {
                return Err(usage("a skill export file must be at most 1 MiB"));
            }
            let v: serde_json::Value =
                serde_json::from_str(&read_json_file(f).map_err(rt)?).map_err(|_| rt("bad_export".into()))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            let name = b.skill_import(&v, args.iter().any(|a| a == "--peer")).map_err(|e| {
                rt(if e == "irreversible_step" {
                    SKILL_IRREVERSIBLE.into()
                } else {
                    e
                })
            })?;
            print(&b.skills().map_err(rt)?.get(&name)).map_err(rt)
        }
        Some("skill forget") => {
            let name = body_pos(args, 4, "a skill name")?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.skill_forget(name).map_err(rt)?;
            print(&serde_json::json!({ "forgotten": name })).map_err(rt)
        }
        // NXDB-67: "cannot do yet" counts per app and intent (records kind `gap`), and the ready gap
        // reports for the P2P-AI gateway's board. SECURITY: every flag is operator input and is
        // allow-listed by body_gaps (app pattern, intent menu, four reasons, version pattern: CWE-20);
        // `reports` only prints the bodies, sending them stays the node's job and the person's choice.
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` gap and competence actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_gap_competence_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("gap list") => {
            print(&nxdb::body_gaps::list(&Body::open(d).map_err(rt)?, flag(args, "--app")).map_err(rt)?).map_err(rt)
        }
        Some("gap note") => {
            let app = flag(args, "--app").ok_or_else(|| usage("body gap note needs --app"))?;
            let intent = flag(args, "--intent").ok_or_else(|| usage("body gap note needs --intent"))?;
            let reason = flag(args, "--reason").ok_or_else(|| usage("body gap note needs --reason"))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            print(&nxdb::body_gaps::note(&mut b, app, intent, reason).map_err(rt)?).map_err(rt)
        }
        Some("gap reports") => {
            let app = flag(args, "--app").ok_or_else(|| usage("body gap reports needs --app"))?;
            let ver = flag(args, "--app-version").ok_or_else(|| usage("body gap reports needs --app-version"))?;
            let min = bounded_flag(args, "--min-count", 1, 1, 1_000_000)?;
            let r = nxdb::body_gaps::reports(&Body::open(d).map_err(rt)?, app, ver, min).map_err(rt)?;
            let mut out = serde_json::to_value(&r).map_err(|e| rt(e.to_string()))?;
            // NXDB-68: `nxdb serve --embodied` takes a report only when its machine signed it.
            if let Some(kd) = flag(args, "--key-dir") {
                let key = nxdb::body_pack::load_or_create_key(Path::new(kd), d).map_err(rt)?;
                let now = nxdb::body_receipts::now_ms();
                let signed: Result<Vec<_>, String> =
                    r.reports.iter().map(|x| nxdb::serve_gaps::sign(&key, x, now)).collect();
                out["signed"] = serde_json::json!(signed.map_err(rt)?);
            }
            print(&out).map_err(rt)
        }
        Some("gap forget") => {
            let app = flag(args, "--app").ok_or_else(|| usage("body gap forget needs --app"))?;
            let intent = flag(args, "--intent").ok_or_else(|| usage("body gap forget needs --intent"))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            let was = nxdb::body_gaps::forget(&mut b, app, intent).map_err(rt)?;
            print(&serde_json::json!({ "forgotten": was })).map_err(rt)
        }
        // NXDB-58.10: the competence ledger (EMB-10). Domains and outcomes are checked by body_competence.
        Some("competence assess") => {
            let domain = body_pos(args, 4, "a domain")?;
            let a = match flag(args, "--at") {
                None => Body::open(d).map_err(rt)?.competence_assess(domain),
                Some(v) => {
                    // Time travel: what the body knew at that moment, assessed as of that moment.
                    let at = store::parse_moment(v)
                        .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?;
                    Body::history_at(d, at)
                        .map_err(rt)?
                        .competence_assess_at(domain, i64::try_from(at).unwrap_or(i64::MAX))
                }
            };
            print(&a.map_err(rt)?).map_err(rt)
        }
        Some("competence report") => print(&Body::open(d).map_err(rt)?.competence_report().map_err(rt)?).map_err(rt),
        Some("competence record") => {
            let domain = body_pos(args, 4, "a domain")?;
            let ok = body_outcome(args)?;
            let weight = bounded_flag(args, "--weight", 1, 1, 1000)? as u32;
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.competence_record_weighted(domain, ok, weight).map_err(rt)?;
            print(&b.competence_assess(domain).map_err(rt)?).map_err(rt)
        }
        Some("competence seed") => {
            let mut b = Body::open_rw(d).map_err(rt)?;
            let n = match (flag(args, "--app"), args.iter().any(|a| a == "--skills")) {
                (Some(app), false) => {
                    let states = b.atlas().map_err(rt)?.states_of(app);
                    b.competence_seed_from_atlas(app, &states).map_err(rt)?
                }
                (None, true) => b.competence_seed_from_skills().map_err(rt)?,
                _ => return Err(usage("body competence seed needs exactly one of --app APP or --skills")),
            };
            print(&serde_json::json!({ "seeded": n })).map_err(rt)
        }
        // NXDB-58.11: associative trails (EMB-11). Sessions, items, titles and notes are checked by
        // body_trails (allow-listed kinds, printable, length caps) before anything is written.
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` trail, learned wait, and done actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_trail_wait_done_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("trail touch") => {
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.trail_touch(body_pos(args, 4, "a session")?, body_pos(args, 5, "an item")?)
                .map_err(rt)?;
            print(&serde_json::json!({ "touched": true })).map_err(rt)
        }
        Some("trail end") => {
            let mut b = Body::open_rw(d).map_err(rt)?;
            let ended = b.trail_end(body_pos(args, 4, "a session")?).map_err(rt)?;
            // NXDB-58.11c: the end waits for the next record; `close` writes it now and reports a failure.
            b.close().map_err(rt)?;
            print(&serde_json::json!({ "ended": ended })).map_err(rt)
        }
        Some("trail recall") => {
            let item = body_pos(args, 4, "an item")?;
            let kind = flag(args, "--kind");
            let limit = bounded_flag(args, "--limit", 10, 1, 100)? as usize;
            let (b, now) = match flag(args, "--at") {
                None => (Body::open(d).map_err(rt)?, None),
                Some(v) => {
                    // Time travel: what was linked at that moment, with strengths as of that moment.
                    let at = store::parse_moment(v)
                        .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?;
                    (
                        Body::history_at(d, at).map_err(rt)?,
                        Some(i64::try_from(at).unwrap_or(i64::MAX)),
                    )
                }
            };
            let associates = match now {
                None => b.trail_recall(item, kind, limit),
                Some(t) => b.trail_recall_at(item, kind, limit, t),
            }
            .map_err(rt)?;
            let trails: Vec<_> = b
                .trails_through(item)
                .map_err(rt)?
                .into_iter()
                .map(|(n, t)| serde_json::json!({"name": n, "title": t}))
                .collect();
            print(&serde_json::json!({ "associates": associates, "trails": trails })).map_err(rt)
        }
        Some("trail save") => {
            // SECURITY: the steps file is untrusted: size cap before reading (CWE-400), strict shape
            // (`item`, optional `note`, nothing else), then the trail rules (CWE-20).
            let (name, title, f) = (
                body_pos(args, 4, "a trail name")?,
                body_pos(args, 5, "a title")?,
                body_pos(args, 6, "a steps file")?,
            );
            let len = std::fs::metadata(f).map_err(|_| rt(format!("cannot read {f}")))?.len();
            if len > 1 << 20 {
                return Err(usage("a steps file must be at most 1 MiB"));
            }
            let steps: Vec<nxdb::body_trails::TrailStep> =
                serde_json::from_str(&read_json_file(f).map_err(rt)?).map_err(|_| rt("bad_trail".into()))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.trail_save(name, title, &steps).map_err(rt)?;
            print(&b.trail_get(name).map_err(rt)?).map_err(rt)
        }
        Some("trail get") => print(
            &Body::open(d)
                .map_err(rt)?
                .trail_get(body_pos(args, 4, "a trail name")?)
                .map_err(rt)?,
        )
        .map_err(rt),
        Some("trail forget") => {
            let mut b = Body::open_rw(d).map_err(rt)?;
            let n = b.trail_forget(body_pos(args, 4, "an item")?).map_err(rt)?;
            print(&serde_json::json!({ "links_removed": n })).map_err(rt)
        }
        // NXDB-58.30: learned settle waits (EMB-30). App names and edge keys are checked by body_waits
        // (printable, length caps) and the time range-checked before anything is written.
        Some("wait observe") => {
            let (app, edge) = (body_pos(args, 4, "an app")?, body_pos(args, 5, "an edge key")?);
            let ms = body_id_at(args, 6, "a settle time in ms")?;
            if !(1..=10_000).contains(&ms) {
                return Err(usage("the settle time must be in 1..=10000 ms"));
            }
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.wait_observe(app, edge, ms as u32).map_err(rt)?;
            print(&b.wait_recommend(app, edge).map_err(rt)?).map_err(rt)
        }
        Some("wait recommend") => {
            let (app, edge) = (body_pos(args, 4, "an app")?, body_pos(args, 5, "an edge key")?);
            let b = match flag(args, "--at") {
                None => Body::open(d).map_err(rt)?,
                Some(v) => {
                    // Time travel: the wait the body would have recommended at that moment.
                    let at = store::parse_moment(v)
                        .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?;
                    Body::history_at(d, at).map_err(rt)?
                }
            };
            print(&b.wait_recommend(app, edge).map_err(rt)?).map_err(rt)
        }
        // NXDB-58.32: done criteria (EMB-32). Registering rules is an operator action (the MCP server has no
        // tool for it); spec and proof files are untrusted and checked by body_done (strict shape, caps).
        Some("done register") => {
            let v = read_small_json(body_pos(args, 4, "a spec file")?, "a spec file")?;
            let spec: nxdb::body_done::DoneSpec = serde_json::from_value(v).map_err(|_| rt("bad_criteria".into()))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            b.done_register(&spec).map_err(rt)?;
            print(&b.done().map_err(rt)?.get(&spec.task_type)).map_err(rt)
        }
        Some("done list") => {
            let b = Body::open(d).map_err(rt)?;
            let specs: Vec<_> = b.done().map_err(rt)?.specs().collect();
            print(&specs).map_err(rt)
        }
        Some("done check") => {
            let ty = body_pos(args, 4, "a task type")?;
            let proof = read_small_json(body_pos(args, 5, "a proof file")?, "a proof file")?;
            print(&Body::open(d).map_err(rt)?.done_check(ty, &proof).map_err(rt)?).map_err(rt)
        }
        // NXDB-58.34: explain one task (EMB-34), read-only; the app is allow-listed by the body.
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` explain, history, fork, log, and advert actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_history_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("explain") => {
            let id = body_id_at(args, 3, "a task id")?;
            let app = flag(args, "--app");
            let rep = match flag(args, "--at") {
                None => Body::open(d).map_err(rt)?.explain_task(id, app),
                Some(v) => {
                    // Time travel: the task, its events and its rules as they were at that moment.
                    let at = store::parse_moment(v)
                        .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?;
                    Body::history_at(d, at).map_err(rt)?.explain_task_at(id, app, at)
                }
            };
            print(&rep.map_err(rt)?).map_err(rt)
        }
        Some("history") => {
            // Read-only time travel: the body as it was at a moment (base state + every record up to it).
            let at = match flag(args, "--at") {
                None => return Err(usage("body history needs --at")),
                Some(v) => store::parse_moment(v)
                    .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?,
            };
            let b = Body::history_at(d, at).map_err(rt)?;
            print(&serde_json::json!({
                "at": at, "status": b.status().map_err(rt)?, "checklist": b.ledger().map_err(rt)?.render_checklist(),
            }))
            .map_err(rt)
        }
        Some("fork") => {
            // NXDB-87: Fork a body at a past moment into a new body directory with an intact hash chain.
            let new_dir = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("body fork needs <body-dir> <new-dir> --at MOMENT"))?;
            let at = match flag(args, "--at") {
                None => return Err(usage("body fork needs --at MOMENT")),
                Some(v) => store::parse_moment(v)
                    .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?,
            };
            let (b, copy) = Body::fork_at(d, new_dir, at).map_err(rt)?;
            print(&serde_json::json!({
                "forked_to": new_dir.display().to_string(),
                "at": at,
                "copy": copy,
                "status": b.status().map_err(rt)?,
            }))
            .map_err(rt)
        }
        Some("log") => {
            let from = match flag(args, "--from") {
                None => 0,
                Some(v) => store::parse_moment(v).ok_or_else(|| usage("--from must be a moment"))?,
            };
            let to = match flag(args, "--to") {
                None => u64::MAX,
                Some(v) => store::parse_moment(v).ok_or_else(|| usage("--to must be a moment"))?,
            };
            let n = bounded_flag(args, "--limit", 100, 1, 100_000)? as usize;
            let recs = Body::records(d, from, to, n).map_err(rt)?;
            let v: Vec<_> = recs
                .iter()
                .map(|r| serde_json::json!({"seq": r.seq, "t": r.t, "h": r.h, "op": r.op}))
                .collect();
            print(&v).map_err(rt)
        }
        // NXDB-58.18: the file journal's person-side commands. `approve` is the ONLY way an irreversible
        // journal step gets its approval: the MCP server has no tool for it (OWASP LLM06, CWE-862).
        Some("advert") => {
            use nxdb::body_directory::{build, Offer};
            let kd = flag(args, "--key-dir").ok_or_else(|| usage("body advert needs --key-dir DIR"))?;
            let name = flag(args, "--profile").ok_or_else(|| usage("body advert needs --profile NAME"))?;
            let all = |f: &str| flags_all(args, f).into_iter().map(str::to_string).collect::<Vec<_>>();
            let offer = Offer {
                os: flag(args, "--os")
                    .ok_or_else(|| usage("body advert needs --os OS"))?
                    .to_string(),
                capabilities: all("--cap"),
                apps: all("--app"),
                sandboxes: all("--sandbox"),
                devices: all("--device"),
                witness: args.iter().any(|a| a == "--witness"),
            };
            // An advert that ends when it is issued takes the machine out of the directory.
            let ttl = if args.iter().any(|a| a == "--withdraw") {
                0
            } else {
                bounded_flag(args, "--ttl-s", 600, 60, 28_800)? as i64 * 1000
            };
            let p = nxdb::body_schema::get_profile(&Body::open(d).map_err(rt)?, name)
                .map_err(rt)?
                .ok_or_else(|| rt("unknown_profile".into()))?;
            let key = nxdb::body_pack::load_or_create_key(Path::new(kd), d).map_err(rt)?;
            print(&build(&p, &offer, &key, nxdb::body_receipts::now_ms(), ttl).map_err(rt)?).map_err(rt)
        }
        // NXDB-58.W5: a second machine's signed verdict over a receipt. Person actions (no MCP tool); files
        // are untrusted: strict shapes, signature checked before anything is stored (CWE-347).
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` journal, vault, and saga actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_journal_vault_saga_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("journal pending" | "journal approve" | "journal status" | "journal undo") => {
            let root = flag(args, "--root").ok_or_else(|| usage("body journal needs --root DIR"))?;
            let num_at = |i: usize, what: &str| -> Result<i64, (u8, String)> {
                i64::try_from(body_id_at(args, i, what)?).map_err(|_| usage(&format!("{what} is too large")))
            };
            let files = |b: &Body| {
                nxdb::body_saga_fs::FileSaga::open(b, root)
                    .map_err(|e| rt(if e == "bad_root" { no_folder("--root ", root) } else { e }))
            };
            match Some(sub) {
                Some("journal pending") => {
                    let b = Body::open(d).map_err(rt)?;
                    let g = files(&b)?;
                    print(&g.pending(&b).map_err(rt)?).map_err(rt)
                }
                Some("journal status") => {
                    let b = Body::open(d).map_err(rt)?;
                    let g = files(&b)?;
                    print(&g.steps(&b, num_at(4, "a saga id")?).map_err(rt)?).map_err(rt)
                }
                Some("journal approve") => {
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    let g = files(&b)?;
                    print(&g.approve(&mut b, num_at(4, "a step id")?).map_err(rt)?).map_err(rt)
                }
                _ => {
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    let g = files(&b)?;
                    print(&g.undo(&mut b, num_at(4, "a saga id")?).map_err(rt)?).map_err(rt)
                }
            }
        }
        // NXDB-58.17: the fact vault's person-side commands. A value is read from a file (never from the
        // command line, where other local users can see it: CWE-214) and never printed (CWE-532).
        Some("vault put" | "vault list" | "vault forget") => {
            use nxdb::body_vault::{fields, forget_field, load_key, load_or_first_key, Policy, Vault, MAX_VALUE};
            let kd = flag(args, "--key-dir").ok_or_else(|| usage("body vault needs --key-dir DIR"))?;
            // SECURITY (PC-NXDB-24 finding): only `put` on a body with NO vault fields may create a key; a put into a
            // body that already has fields needs the key that opens them, so a wrong --key-dir cannot silently give one
            // body two keys (NIST SC-12). `list` and `forget` open nothing and never create a key, so they go on without
            // the right one, and with a damaged one: they are the way on when it is lost.
            let kd = Path::new(kd);
            let lost = |e: &String| matches!(e.as_str(), "no_key" | "wrong_key" | "bad_key");
            match Some(sub) {
                Some("vault list") => {
                    let b = Body::open(d).map_err(rt)?;
                    let list = fields(&b).map_err(rt)?;
                    match load_key(kd, d).and_then(|k| Vault::for_body(&k, &b)) {
                        Err(e) if lost(&e) && !list.is_empty() => eprintln!("nxdb: warning: {}", vault_key_error(e)),
                        Err(e) if !lost(&e) => return Err(rt(vault_key_error(e))),
                        _ => {}
                    }
                    print(&list).map_err(rt)
                }
                Some("vault forget") => {
                    load_key(kd, d)
                        .map(|_| ())
                        .or_else(|e| if lost(&e) { Ok(()) } else { Err(rt(vault_key_error(e))) })?;
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    let gone = forget_field(&mut b, body_pos(args, 4, "a field name")?).map_err(rt)?;
                    print(&serde_json::json!({ "forgotten": gone })).map_err(rt)
                }
                _ => {
                    let v =
                        load_or_first_key(&Body::open(d).map_err(rt)?, kd, d).map_err(|e| rt(vault_key_error(e)))?;
                    let name = body_pos(args, 4, "a field name")?;
                    let vf = flag(args, "--value-file").ok_or_else(|| usage("vault put needs --value-file FILE"))?;
                    // SECURITY: bounded read of a regular file, no links (CWE-400, CWE-59).
                    let m = std::fs::symlink_metadata(vf).map_err(|_| rt("io".into()))?;
                    if !m.file_type().is_file() || m.len() > MAX_VALUE as u64 + 2 {
                        return Err(rt("bad_value".into()));
                    }
                    let raw = std::fs::read_to_string(vf).map_err(|_| rt("bad_value".into()))?;
                    let value = raw.strip_suffix('\n').unwrap_or(&raw);
                    let value = value.strip_suffix('\r').unwrap_or(value);
                    let policy = Policy {
                        allow: flags_all(args, "--allow").into_iter().map(str::to_string).collect(),
                        ask_first: args.iter().any(|a| a == "--ask-first"),
                        max_per_day: bounded_flag(args, "--max-per-day", 20, 1, 1000)? as u32,
                    };
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    v.put(&mut b, name, value, &policy).map_err(|e| {
                        if e == "bad_policy" {
                            // Name the accepted forms (PC-NXDB-24 finding); the code stays `bad_policy`.
                            rt(
                                "bad_policy: --allow takes 1..32 of site:<host>, site:*.<domain> or app:<id>; \
                                --max-per-day 1..1000"
                                    .into(),
                            )
                        } else {
                            rt(e)
                        }
                    })?;
                    print(&serde_json::json!({ "stored": name })).map_err(rt)
                }
            }
        }
        // NXDB-58.18: the action saga. `--approved-by-person` exists only here, for the person at the
        // terminal; the MCP tool refuses a model-supplied approval (`approval_not_from_model`).
        Some("saga list" | "saga record" | "saga rollback") => {
            use nxdb::body_saga::{CompensatingAction, Reversibility, SagaJournal};
            let sg = SagaJournal::new();
            match Some(sub) {
                Some("saga list") => {
                    let lim = bounded_flag(args, "--limit", 50, 1, 200)? as usize;
                    let b = Body::open(d).map_err(rt)?;
                    print(&sg.list(&b, flag(args, "--session"), lim).map_err(rt)?).map_err(rt)
                }
                Some("saga rollback") => {
                    let lim = bounded_flag(args, "--limit", 20, 1, 200)? as usize;
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    print(
                        &sg.rollback_last(&mut b, body_pos(args, 4, "a session")?, lim)
                            .map_err(rt)?,
                    )
                    .map_err(rt)
                }
                _ => {
                    let need = |n: &str| flag(args, n).ok_or_else(|| usage(&format!("saga record needs {n}")));
                    let rev = Reversibility::parse(need("--reversibility")?).map_err(rt)?;
                    let comp = flag(args, "--comp-kind").map(|k| CompensatingAction {
                        kind: k.to_string(),
                        target: flag(args, "--comp-target").unwrap_or("").to_string(),
                        payload_json: flag(args, "--comp-payload").unwrap_or("{}").to_string(),
                    });
                    let approved = args.iter().any(|a| a == "--approved-by-person");
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    let seq = sg
                        .record(
                            &mut b,
                            need("--session")?,
                            need("--kind")?,
                            need("--target")?,
                            rev,
                            comp.as_ref(),
                            approved,
                        )
                        .map_err(rt)?;
                    print(&serde_json::json!({ "seq": seq })).map_err(rt)
                }
            }
        }
        // NXDB-58.W2: this machine's signed directory advert, printed for `POST /v1/bodies`. A person action
        // (no MCP tool, OWASP LLM06): the owner names every app and sandbox that is shared (CWE-359).
        _ => unreachable!(),
    }
}

/// Runs `nxdb body` witness and pack actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn body_witness_pack_cmd(args: &[String], sub: &str, d: &Path) -> Result<(), (u8, String)> {
    use nxdb::body::Body;
    match Some(sub) {
        Some("witness sign") => {
            let kd = flag(args, "--key-dir").ok_or_else(|| usage("body witness sign needs --key-dir DIR"))?;
            let v = read_small_json(body_pos(args, 4, "a statement file")?, "a statement file")?;
            let st = serde_json::from_value(v).map_err(|_| rt("bad_witness".into()))?;
            let key = nxdb::body_pack::load_or_create_key(Path::new(kd), d).map_err(rt)?;
            print(&nxdb::body_witness::sign(&key, st).map_err(rt)?).map_err(rt)
        }
        Some("witness attach") => {
            let seq = body_id_at(args, 4, "a receipt number")? as i64;
            let v = read_small_json(body_pos(args, 5, "a verdict file")?, "a verdict file")?;
            let w = serde_json::from_value(v).map_err(|_| rt("bad_witness".into()))?;
            let mut b = Body::open_rw(d).map_err(rt)?;
            nxdb::body_witness::attach(&mut b, seq, &w).map_err(rt)?;
            print(&nxdb::body_witness::list(&b, seq).map_err(rt)?).map_err(rt)
        }
        Some("witness list") => {
            let seq = body_id_at(args, 4, "a receipt number")? as i64;
            print(&nxdb::body_witness::list(&Body::open(d).map_err(rt)?, seq).map_err(rt)?).map_err(rt)
        }
        // NXDB-58.14: signed embodied packs (nexus-embodb's format, so embodb and the P2P-AI Go reader read
        // them). Person actions only (no MCP tool, OWASP LLM06). Keys live in --key-dir, never inside the
        // body; trusted publisher keys come from --trust / --trust-file (deny by default, NIST AC-3);
        // NEXUS_REQUIRE_PQ=1 refuses Ed25519-only packs.
        Some("pack key" | "pack export" | "pack verify" | "pack import") => {
            use nxdb::body_pack::{self, ExportOptions, Policy};
            let no_pq = args.iter().any(|a| a == "--no-pq");
            let key_dir = flag(args, "--key-dir").map(Path::new);
            let trusted = || -> Result<Vec<String>, (u8, String)> {
                let mut t: Vec<String> = flags_all(args, "--trust").into_iter().map(str::to_string).collect();
                if let Some(tf) = flag(args, "--trust-file") {
                    // SECURITY: bounded read of a regular file, no links (CWE-400, CWE-59).
                    let m = std::fs::symlink_metadata(tf).map_err(|_| rt("io".into()))?;
                    if !m.file_type().is_file() || m.len() > 256 * 1024 {
                        return Err(rt("bad_trust_file".into()));
                    }
                    let text = std::fs::read_to_string(tf).map_err(|_| rt("bad_trust_file".into()))?;
                    t.extend(
                        text.lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty() && !l.starts_with('#'))
                            .map(str::to_string),
                    );
                }
                // SECURITY: every trusted key is exactly 64 hex characters; at most 1,000 (CWE-20, CWE-400).
                if t.len() > 1000
                    || t.iter()
                        .any(|k| k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(usage("--trust / --trust-file need Ed25519 keys as 64 hex characters"));
                }
                Ok(t)
            };
            let own = || -> Result<Option<String>, (u8, String)> {
                match key_dir {
                    Some(kd) => Ok(Some(body_pack::public_key_hex(
                        &body_pack::load_or_create_key(kd, d).map_err(rt)?,
                    ))),
                    None => Ok(None),
                }
            };
            let pack_file = || -> Result<body_pack::Pack, (u8, String)> {
                let f = flag(args, "--file").ok_or_else(|| usage("body pack needs --file PACK"))?;
                body_pack::read_file(Path::new(f)).map_err(rt)
            };
            match Some(sub) {
                Some("pack key") => {
                    let kd = key_dir.ok_or_else(|| usage("body pack key needs --key-dir DIR"))?;
                    let k = body_pack::load_or_create_key(kd, d).map_err(rt)?;
                    let pq = if no_pq {
                        None
                    } else {
                        Some(body_pack::load_or_create_pq_key(kd, d).map_err(rt)?.key_id())
                    };
                    print(&serde_json::json!({"public_key": body_pack::public_key_hex(&k), "pq_key_id": pq}))
                        .map_err(rt)
                }
                Some("pack export") => {
                    let kd = key_dir.ok_or_else(|| usage("body pack export needs --key-dir DIR"))?;
                    let out = flag(args, "--out").ok_or_else(|| usage("body pack export needs --out FILE"))?;
                    let apps: Vec<String> = flags_all(args, "--app").into_iter().map(str::to_string).collect();
                    let k = body_pack::load_or_create_key(kd, d).map_err(rt)?;
                    let pq = if no_pq {
                        None
                    } else {
                        Some(body_pack::load_or_create_pq_key(kd, d).map_err(rt)?)
                    };
                    let opt = ExportOptions {
                        atlas: !args.iter().any(|a| a == "--no-atlas"),
                        skills: !args.iter().any(|a| a == "--no-skills"),
                        include_labels: args.iter().any(|a| a == "--labels"),
                        created_at: None,
                    };
                    let b = Body::open(d).map_err(rt)?;
                    let p = body_pack::export(&b, &apps, opt, &k, pq.as_ref()).map_err(rt)?;
                    // A pack that holds less than the person made says so, also when the pack itself goes to stdout.
                    let stay = match opt.skills {
                        true => body_pack::skills_left_out(&b, &apps).map_err(rt)?,
                        false => Vec::new(),
                    };
                    if !stay.is_empty() {
                        eprintln!(
                            "nxdb: {} skill(s) stay here: {}. Each has a step that sends, pays or deletes, or touches a screen of an \
                             app that this pack is not for (name that app with --app too, if you want to share both)",
                            stay.len(),
                            stay.join(", ")
                        );
                    }
                    // NXDB-58.15: `--out -` writes the pack to stdout (the runtime's swarm share reads it
                    // from a jailed child that may not create files).
                    if out == "-" {
                        let line = serde_json::to_string(&p).map_err(|_| rt("io".into()))?;
                        return say(&format!("{line}\n")).map(|_| ()).map_err(rt);
                    }
                    body_pack::write_file(Path::new(out), &p).map_err(rt)?;
                    let segs: Vec<&String> = p.segments.keys().collect();
                    let mut rep = serde_json::json!({"written": out, "publisher": p.public_key,
                        "post_quantum": p.pq_signature.is_some(), "segments": segs, "skills_left_out": stay});
                    if opt.atlas && opt.include_labels {
                        // The person asked for the names: say how many are not theirs, so they are not looked for.
                        let left = b.labels_left_out(&apps).map_err(rt)?;
                        rep["names_left_out"] = left.into();
                        if left > 0 {
                            eprintln!(
                                "nxdb: {left} screen name(s) stay here: they came from other machines, or it is not known \
                                 who gave them. Name a screen again with `nxdb body label` to share your own name."
                            );
                        }
                    }
                    print(&rep).map_err(rt)
                }
                Some("pack verify") => {
                    let p = pack_file()?;
                    let (h, v2) =
                        body_pack::verify(&p, &trusted()?, own()?.as_deref(), Policy::from_env()).map_err(rt)?;
                    print(
                        &serde_json::json!({"ok": true, "publisher": p.public_key.to_ascii_lowercase(),
                        "post_quantum": p.pq_signature.is_some(), "format": h.format, "apps": h.apps,
                        "created_at": h.created_at, "merkle_root": h.merkle_root,
                        "segments": h.segments.iter().map(|s| &s.name).collect::<Vec<_>>(), "v2": v2}),
                    )
                    .map_err(rt)
                }
                _ => {
                    let p = pack_file()?;
                    let only: Option<Vec<String>> =
                        flag(args, "--only").map(|o| o.split(',').map(str::to_string).collect());
                    let (t, o) = (trusted()?, own()?);
                    let mut b = Body::open_rw(d).map_err(rt)?;
                    let rep = body_pack::import(&mut b, &p, &t, o.as_deref(), only.as_deref(), Policy::from_env())
                        .map_err(rt)?;
                    print(&rep).map_err(rt)
                }
            }
        }
        _ => unreachable!(),
    }
}

/// Runs `nxdb code` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_code(args: &[String]) -> Result<(), (u8, String)> {
    {
        // NXDB-58.3: the code graph (EMB-3 carried into NXDB). The root is operator input; handles, paths and
        // text files are untrusted and checked by body_code (root confinement, caps, hash preconditions).
        // Edits are journaled in a body (taken with its writer lock); reads need no body.
        use nxdb::body::Body;
        use nxdb::body_code::{CodeGraph, MAX_REPLACEMENT_BYTES};
        let sub = args.get(1).map(String::as_str);
        let pos = |i: usize, what: &str| args.get(i).ok_or_else(|| usage(&format!("code needs {what}")));
        let limit = |default: u64, hi: u64| -> Result<usize, (u8, String)> {
            match num::<u64>(args, "--limit").map_err(|e| usage(&e))? {
                None => Ok(default as usize),
                Some(v) if (1..=hi).contains(&v) => Ok(v as usize),
                Some(_) => Err(usage(&format!("--limit must be in 1..={hi}"))),
            }
        };
        if sub == Some("edits") {
            let b = Body::open(Path::new(pos(2, "a body folder")?)).map_err(rt)?;
            return print(&b.code_edits().map_err(rt)?.list(limit(100, 10_000)?)).map_err(rt);
        }
        let root = pos(2, "a root folder")?;
        let index = flag(args, "--index").map(Path::new);
        let mut g = CodeGraph::open(root, index).map_err(|e| match &e[..] {
            "bad_root" => rt(no_folder("", root)),
            _ => rt(code_index_error(e, flag(args, "--index"))),
        })?;
        let asks = matches!(
            sub,
            Some("outline" | "find" | "refs" | "callers" | "read" | "replace" | "bench")
        );
        // An undo needs no index, but a named one must be able to take the changed file.
        let asks = asks || (sub == Some("undo") && index.is_some());
        if asks && !g.indexed() {
            match index {
                // No stored index named: the folder is read now and the index stays in memory, as `nxdb mcp
                // --code-root` does at start.
                None => {
                    let s = g.index().map_err(rt)?;
                    // Correctness: a name that is only in a file nobody read must not look like one that does not exist.
                    if s.skipped > 0 {
                        eprintln!(
                            "nxdb: warning: {} files were not read (over 2 MiB, not readable or over the number of \
                             files); the answer says nothing about them",
                            s.skipped
                        );
                    }
                }
                // Correctness: a named index that is missing, damaged or of another folder must not look like
                // "there is no such symbol".
                Some(p) => {
                    return Err(rt(format!(
                        "{} is no usable code index of this folder: make it first with `nxdb code index <root> \
                             --index FILE`",
                        p.display()
                    )))
                }
            }
        }
        let body_dir = || {
            flag(args, "--body")
                .map(Path::new)
                .ok_or_else(|| usage("code edits need --body BODY-DIR (the edit journal)"))
        };
        match sub {
            Some("index") => print(&g.index().map_err(rt)?).map_err(rt),
            Some("outline") => print(&g.outline(pos(3, "a path")?).map_err(rt)?).map_err(rt),
            Some("find") => print(&g.find(pos(3, "a name")?, limit(50, 500)?).map_err(rt)?).map_err(rt),
            Some("refs") => print(&g.refs(pos(3, "a name")?, limit(200, 2000)?).map_err(rt)?).map_err(rt),
            Some("callers") => print(&g.callers(pos(3, "a name")?, limit(200, 2000)?).map_err(rt)?).map_err(rt),
            Some("read") => print(&g.read(pos(3, "a handle")?).map_err(rt)?).map_err(rt),
            Some("replace") => {
                let handle = pos(3, "a handle")?;
                let sha = flag(args, "--sha").ok_or_else(|| usage("code replace needs --sha"))?;
                let f = flag(args, "--text-file").ok_or_else(|| usage("code replace needs --text-file"))?;
                // SECURITY: the replacement is capped before it is read (CWE-400).
                let len = std::fs::metadata(f).map_err(|_| rt(format!("cannot read {f}")))?.len();
                if len > MAX_REPLACEMENT_BYTES as u64 {
                    return Err(rt("bad_text".into()));
                }
                let text = std::fs::read_to_string(f).map_err(|_| rt(format!("cannot read {f} as UTF-8")))?;
                let mut b = Body::open_rw(body_dir()?).map_err(rt)?;
                print(&g.replace(&mut b, handle, sha, &text).map_err(rt)?).map_err(rt)
            }
            Some("undo") => {
                let id: u64 = pos(3, "an edit id")?
                    .parse()
                    .map_err(|_| usage("the edit id must be a number"))?;
                let mut b = Body::open_rw(body_dir()?).map_err(rt)?;
                print(&g.undo(&mut b, id).map_err(rt)?).map_err(rt)
            }
            Some("bench") => print(&g.bench().map_err(rt)?).map_err(rt),
            _ => Err(usage("unknown code subcommand")),
        }
    }
    // The earlier single-folder notebook's role pick (notebook::quick), kept for its callers.
}

/// Runs `nxdb notebook pick-role` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_notebook_pick_role(args: &[String]) -> Result<(), (u8, String)> {
    let dir = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage("notebook pick-role needs <dir> <query>"))?;
    let q = args
        .get(3)
        .ok_or_else(|| usage("notebook pick-role needs <dir> <query>"))?;
    let st = notebook::NotebookStore::open(dir).map_err(rt)?;
    print(&st.pick_role(q).map_err(rt)?).map_err(rt)
}

/// Runs `nxdb store` commands across isolated stack frames (`#[inline(never)]`).
#[inline(never)]
fn cmd_store(args: &[String]) -> Result<(), (u8, String)> {
    let sf = StoreFlags {
        k: bounded_flag(args, "--k", 20, 1, 1000)? as usize,
        max_sketch: bounded_flag(args, "--max-sketch", 64, 1, 100_000)? as usize,
        ram: bounded_flag(args, "--sketch-ram-mb", store::DEFAULT_SKETCH_RAM_MB, 0, 1 << 20)?,
        cache_mb: bounded_flag(args, "--cache-mb", 0, 0, 1 << 20)?,
    };
    match args.get(1).map(String::as_str) {
        Some("build") | Some("query") | Some("batch") | Some("concurrency") | Some("slice") | Some("slice-check")
        | Some("teach") => store_build_query_cmd(args, &sf),
        Some("research-lookup") | Some("research-remember") | Some("import") => store_import_research_cmd(args, &sf),
        Some("forget") | Some("op") | Some("stats") | Some("passages") | Some("compact") | Some("index-ids")
        | Some("history") | Some("log") | Some("edit-bench") => store_admin_cmd(args, &sf),
        Some("tiers") => store_tiers_cli(args),
        _ => Err(usage(
            "store needs build, query, batch, concurrency, slice, slice-check, teach, forget, research-lookup, \
             research-remember, import, op, stats, passages, compact, index-ids, log, history, tiers or edit-bench",
        )),
    }
}

/// Runs `nxdb store` build, query, batch, concurrency, slice, and teach actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn store_build_query_cmd(args: &[String], sf: &StoreFlags) -> Result<(), (u8, String)> {
    let StoreFlags {
        k,
        max_sketch,
        ram,
        cache_mb,
    } = *sf;
    let _ = (k, max_sketch, ram, cache_mb);
    match args.get(1).map(String::as_str) {
        Some("build") => {
            let c = args.get(2).ok_or_else(|| usage("store build needs a corpus file"))?;
            let o = args
                .get(3)
                .ok_or_else(|| usage("store build needs a new store folder"))?;
            let bits = bounded_flag(args, "--sketch-bits", router::DEFAULT_SKETCH_BITS as u64, 1, 32)? as u32;
            // Audit 2026-12-19 item 14: `--compress zstd[:LEVEL]` stores document text per-chunk compressed. Read
            // before the wear budget is charged, so a refused value costs nothing.
            let codec = match flag(args, "--compress") {
                None => None,
                Some(v) => Some(store::parse_docs_codec(v).map_err(|e| usage(&e))?),
            };
            // Planned: documents, sketches and 4 KiB segment alignment came to 1.24x the corpus file on
            // DBpedia (183 MB -> 227 MB); 1.6x leaves room, and the charge is settled to the real size.
            let n = file_len(Path::new(c));
            let charge = wear_begin(args, Path::new(o), n.saturating_mul(8) / 5 + (16 << 20))?;
            let rep = store::build_with_codec(Path::new(c), Path::new(o), bits, codec).map_err(rt)?;
            wear_end(charge, store_bytes(Path::new(o)));
            print(&rep).map_err(rt)
        }
        Some("query") => {
            let d = args.get(2).ok_or_else(|| usage("store query needs a store folder"))?;
            let q = args.get(3).ok_or_else(|| usage("store query needs the query text"))?;
            // SECURITY: query text capped like router queries (CWE-400).
            if q.len() > 64 * 1024 {
                return Err(usage("query text longer than 64 KiB"));
            }
            let limit = bounded_flag(args, "--limit", 10, 1, 10_000)? as usize;
            let mode = sliced_flag_or(args, sliced::SlicedUse::OneShot)?;
            let mut st = store::Store::open_with(Path::new(d), ram, mode).map_err(rt)?;
            st.set_cache_mb(cache_mb);
            st.count_uses();
            let read_topics = args.iter().any(|a| a == "--read-topics");
            // Audit 2026-12-19 item 22: `--variants N` (0..32, default 0 = off) retries a query with no exact
            // match in up to N inflected phrasings the store knows.
            let variants = bounded_flag(args, "--variants", 0, 0, store::variants::MAX_VARIANTS as u64)? as usize;
            let r = st.query_with_variants(q, max_sketch, k, limit, read_topics, variants);
            // NXDB-38i: a router word table failure is an error, never an empty answer (fail closed).
            if let Some(e) = &r.router_error {
                return Err(rt(e.clone()));
            }
            print(&r).map_err(rt)?;
            // NXDB-56: a store with tiers counts the partitions this query used (one small JSON write). The
            // answer comes first: another program that edits the store must not cost it.
            write_uses(&st);
            Ok(())
        }
        Some("batch") => {
            let d = args.get(2).ok_or_else(|| usage("store batch needs a store folder"))?;
            let qf = args.get(3).ok_or_else(|| usage("store batch needs a queries file"))?;
            let lq = bounded_flag(args, "--limit-queries", 100_000, 1, 100_000)? as usize;
            let mut st = store::Store::open_with(Path::new(d), ram, sliced_flag(args)?).map_err(rt)?;
            st.set_cache_mb(cache_mb);
            let read_topics = args.iter().any(|a| a == "--read-topics");
            print(&store::batch(&st, Path::new(qf), max_sketch, k, lq, read_topics).map_err(rt)?).map_err(rt)
        }
        Some("concurrency") => {
            // NXDB-18 benchmark: N agents on one store, shared cache on or off (read-only).
            let d = args
                .get(2)
                .ok_or_else(|| usage("store concurrency needs a store folder"))?;
            let qf = args
                .get(3)
                .ok_or_else(|| usage("store concurrency needs a queries file"))?;
            let threads = bounded_flag(args, "--threads", 4, 1, 64)? as usize;
            let per = bounded_flag(args, "--per-thread", 100, 1, 100_000)? as usize;
            let pool = bounded_flag(args, "--pool", 500, 1, 100_000)? as usize;
            let seed = bounded_flag(args, "--seed", 1, 0, u64::MAX)?;
            let zipf = match num::<f64>(args, "--zipf").map_err(|e| usage(&e))? {
                None => 1.0,
                Some(z) if z.is_finite() && (0.0..=3.0).contains(&z) => z,
                Some(_) => return Err(usage("--zipf must be in 0..=3")),
            };
            let mut st = store::Store::open_with(Path::new(d), ram, sliced_flag(args)?).map_err(rt)?;
            st.set_cache_mb(cache_mb);
            let read_topics = args.iter().any(|a| a == "--read-topics");
            let r = store::concurrency(
                &st,
                Path::new(qf),
                threads,
                per,
                pool,
                zipf,
                seed,
                read_topics,
                max_sketch,
                k,
            )
            .map_err(rt)?;
            print(&r).map_err(rt)
        }
        Some("slice") => {
            // NXDB-5c: writes <store>/sketch-sliced.nxdbp (new file only) from the verified sketches.
            let d = args.get(2).ok_or_else(|| usage("store slice needs a store folder"))?;
            let mg = bounded_flag(
                args,
                "--max-groups",
                sliced::DEFAULT_MAX_GROUPS as u64,
                1,
                sliced::MAX_GROUPS as u64,
            )?;
            // Planned: sketches were 8 % of the DBpedia store; a quarter of the folder leaves room, and the
            // charge is settled to the real file size.
            let dest = Path::new(d).join(sliced::SLICED_FILE);
            let charge = wear_begin(args, &dest, store_bytes(Path::new(d)) / 4 + (16 << 20))?;
            let rep = sliced::build(Path::new(d), mg as usize).map_err(rt)?;
            wear_end(charge, file_len(&dest));
            print(&rep).map_err(rt)
        }
        Some("slice-check") => {
            // NXDB-5c parity + latency: per-partition sketches vs sliced (RAM, disk). Read-only.
            let d = args
                .get(2)
                .ok_or_else(|| usage("store slice-check needs a store folder"))?;
            let qf = args
                .get(3)
                .ok_or_else(|| usage("store slice-check needs a queries file"))?;
            let lq = bounded_flag(args, "--limit-queries", 100_000, 1, 100_000)? as usize;
            print(&sliced::check(Path::new(d), Path::new(qf), lq).map_err(rt)?).map_err(rt)
        }
        Some("teach") => {
            // NXDB-35: teach one document (text from a file or stdin, <= 64 KiB).
            let d = Path::new(args.get(2).ok_or_else(|| usage("store teach needs a store folder"))?);
            let leaf = flag(args, "--leaf").ok_or_else(|| usage("store teach needs --leaf TOPIC (1 to 6 levels)"))?;
            let src = flag(args, "--file").ok_or_else(|| usage("store teach needs --file FILE (or -)"))?;
            let id = num::<u64>(args, "--id").map_err(|e| usage(&e))?;
            let text = read_text_capped(src, store::MAX_TEACH_BYTES).map_err(rt)?;
            // NXDB-52: optional citation (a link or file name; checked by the store: length, no controls).
            let source = flag(args, "--source");
            // NXDB-38b: edit-only open (no topic word table, id index header only) with one-shot sketch
            // mode (one edit per process: sliced rows are read per lookup, not loaded).
            let mut st =
                store::EditStore::open_with(d, sliced_flag_or(args, sliced::SlicedUse::OneShot)?).map_err(rt)?;
            // Planned: one partition rewrite (<= 1 MiB after the append cap) plus the edits files (a
            // journal record, or a fold that rewrites the checkpoint).
            let planned = (2 << 20) + edits_files_len(d).saturating_mul(2);
            let charge = wear_begin_edit(args, d, planned)?;
            let r = st.teach_with_source(leaf, &text, id, source).map_err(rt)?;
            // The bytes this process really wrote (the partition file, the journal record, any fold). A text the topic
            // already holds rewrote no partition.
            wear_end(charge, st.disk_bytes_written());
            print(&r).map_err(rt)
        }
        _ => unreachable!(),
    }
}

/// Runs `nxdb store` research and document import actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn store_import_research_cmd(args: &[String], sf: &StoreFlags) -> Result<(), (u8, String)> {
    let StoreFlags {
        k,
        max_sketch,
        ram,
        cache_mb,
    } = *sf;
    let _ = (k, max_sketch, ram, cache_mb);
    match args.get(1).map(String::as_str) {
        Some("research-lookup") => {
            // NXDB-38: is this link already read and learned? (fresh / stale / missing)
            let d = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("store research-lookup needs a store folder"))?,
            );
            let url = args.get(3).ok_or_else(|| usage("store research-lookup needs a link"))?;
            let count = !args.iter().any(|a| a == "--no-count");
            // Light path: research cache, partition list and the page's partitions only (no topic models).
            print(&store::research_lookup_dir(d, url, count).map_err(rt)?).map_err(rt)
        }
        Some("research-remember") => {
            // NXDB-38: learn a page's text into a topic and cache its link.
            let d = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("store research-remember needs a store folder"))?,
            );
            let url = args
                .get(3)
                .ok_or_else(|| usage("store research-remember needs a link"))?;
            let leaf = flag(args, "--leaf")
                .ok_or_else(|| usage("store research-remember needs --leaf TOPIC (1 to 6 levels)"))?;
            let src = flag(args, "--file").ok_or_else(|| usage("store research-remember needs --file FILE (or -)"))?;
            let title = flag(args, "--title").unwrap_or("");
            let ttl = bounded_flag(args, "--ttl-days", 0, 0, store::MAX_TTL_DAYS as u64)? as u32;
            let text = read_text_capped(src, store::MAX_PAGE_BYTES).map_err(rt)?;
            let mut st =
                store::EditStore::open_with(d, sliced_flag_or(args, sliced::SlicedUse::OneShot)?).map_err(rt)?;
            // Planned: a rewrite per part and per old part forgotten (<= 1 MiB each) plus the edits files.
            let parts = (text.len() / store::DEFAULT_CHUNK_CHARS + 1) as u64 * 2;
            // NXDB-38g: plus one research checkpoint (a fold rewrites it every 256 KiB of journal).
            let planned = parts
                .saturating_mul((2 << 20) + edits_files_len(d).saturating_mul(2))
                .saturating_add(file_len(&d.join(store::RESEARCH_FILE)));
            let charge = wear_begin_edit(args, d, planned)?;
            let r = st
                .research_remember(url, title, &text, leaf, (ttl > 0).then_some(ttl))
                .map_err(rt)?;
            // Every partition file rewritten (by the new parts and by each forget), the journal records, the research
            // record and any fold.
            wear_end(charge, st.disk_bytes_written());
            print(&r).map_err(rt)?;
            // A page that changed replaces its older text, which an archive may still hold (CWE-212).
            warn_text_remains(d, &r.text_may_remain_in);
            Ok(())
        }
        Some("import") => {
            // NXDB-38: teach a document (office file, PDF, e-book via nexus-docconv; Markdown / text
            // directly) as cited parts.
            let d = Path::new(args.get(2).ok_or_else(|| usage("store import needs a store folder"))?);
            let f = args.get(3).ok_or_else(|| usage("store import needs a document file"))?;
            let leaf = flag(args, "--leaf").ok_or_else(|| usage("store import needs --leaf TOPIC (1 to 6 levels)"))?;
            let chunk = bounded_flag(
                args,
                "--chunk-chars",
                store::DEFAULT_CHUNK_CHARS as u64,
                store::MIN_CHUNK_CHARS as u64,
                store::MAX_CHUNK_CHARS as u64,
            )? as usize;
            let timeout = bounded_flag(args, "--timeout", store::DEFAULT_TIMEOUT.as_secs(), 1, 600)?;
            // NXDB-52: `-` reads Markdown already converted (the runtime converts documents in its own
            // isolated helper) from stdin; then --name gives the citation and its extension is not used.
            let stdin_md = f == "-";
            if stdin_md && flag(args, "--name").is_none() {
                return Err(usage("store import - needs --name NAME (the citation)"));
            }
            // OMS-D5: a sheet, view or table file is taught as one sentence per row, so every number keeps its unit
            // and uncertainty wherever the document is cut.
            let is_table = !stdin_md && (f.ends_with(".nxs") || f.ends_with(".nxdbp"));
            let label = if stdin_md || is_table {
                "md"
            } else {
                store::label_for_name(f).ok_or_else(|| {
                    usage("store import takes .md, .markdown, .txt, .nxs, a table file or a format nexus-docconv reads")
                })?
            };
            let name = flag(args, "--name").unwrap_or(f);
            let text = store::is_text_label(label);
            let conv = if text {
                None
            } else {
                Some(
                    store::ExternalConverter::from_env(std::time::Duration::from_secs(timeout)).ok_or_else(|| {
                        rt(
                            "nexus-docconv not found: set NEXUS_DOCCONV_BIN to its absolute path or put it \
                                next to nxdb"
                                .to_string(),
                        )
                    })?,
                )
            };
            let cap = if text {
                store::MAX_DOC_MARKDOWN_BYTES
            } else {
                store::MAX_DOC_INPUT_BYTES
            };
            let bytes = if stdin_md {
                // SECURITY: the same cap as a Markdown file, read from the open handle (CWE-400).
                read_text_capped("-", cap).map_err(rt)?.into_bytes()
            } else if is_table {
                let t = nxdb::table::context::load(Path::new(f), Default::default()).map_err(rt)?;
                nxdb::table::context::sentences(&t.book, &t.calc, cap)
                    .map_err(rt)?
                    .into_bytes()
            } else {
                read_file_capped(f, cap).map_err(rt)?
            };
            // NXDB-38b: a file this store imported before, unchanged (same bytes, topic, name, part size and
            // converter), whose documents are all still there, is not converted again: same report, nothing
            // written.
            let ident = match &conv {
                None => Some("text".to_string()),
                Some(c) => c.identity(),
            };
            let key = ident.map(|i| store::import_key(leaf, &store::citation_name(name), chunk, label, &i, &bytes));
            if let Some(k) = &key {
                if let Some(r) = store::import_unchanged(d, k, leaf, name).map_err(rt)? {
                    print(&r).map_err(rt)?;
                    return whole_document(&r);
                }
            }
            let markdown = match &conv {
                None => String::from_utf8(bytes).map_err(|_| rt("the document is not UTF-8 text".to_string()))?,
                Some(c) => c.convert(&bytes, label).map_err(rt)?,
            };
            let mut st =
                store::EditStore::open_with(d, sliced_flag_or(args, sliced::SlicedUse::OneShot)?).map_err(rt)?;
            let parts = (markdown.len() / chunk + 1).min(store::MAX_DOC_CHUNKS) as u64;
            let planned = parts.saturating_mul((2 << 20) + edits_files_len(d).saturating_mul(2));
            let charge = wear_begin_edit(args, d, planned)?;
            let r = st
                .import_document_keyed(leaf, name, &markdown, chunk, key.as_deref())
                .map_err(rt)?;
            // The partition files, one journal record for the whole document (plus any fold) and the import record.
            wear_end(charge, st.disk_bytes_written());
            print(&r).map_err(rt)?;
            whole_document(&r)
        }
        _ => unreachable!(),
    }
}

/// Runs `nxdb store` maintenance, inspection, history, and benchmark actions (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn store_admin_cmd(args: &[String], sf: &StoreFlags) -> Result<(), (u8, String)> {
    let StoreFlags {
        k,
        max_sketch,
        ram,
        cache_mb,
    } = *sf;
    let _ = (k, max_sketch, ram, cache_mb);
    match args.get(1).map(String::as_str) {
        Some("forget") => {
            let d = Path::new(args.get(2).ok_or_else(|| usage("store forget needs a store folder"))?);
            let id: u64 = args
                .get(3)
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| usage("store forget needs a document id"))?;
            let mut st =
                store::EditStore::open_with(d, sliced_flag_or(args, sliced::SlicedUse::OneShot)?).map_err(rt)?;
            let planned = (2 << 20) + edits_files_len(d).saturating_mul(2);
            let charge = wear_begin_edit(args, d, planned)?;
            let r = st.forget(id).map_err(rt)?;
            wear_end(charge, st.disk_bytes_written());
            print(&r).map_err(rt)?;
            warn_text_remains(d, &r.text_may_remain_in);
            Ok(())
        }
        Some("op") => {
            // NXDB-52: one JSON request on stdin, one JSON answer on stdout (the runtime's jailed helper
            // interface; untrusted data never on argv, CWE-214). Write ops need --write (deny by default).
            let d = args.get(2).ok_or_else(|| usage("store op needs a store folder"))?;
            let write = args.iter().any(|a| a == "--write");
            let mut req = Vec::new();
            // SECURITY: bounded read of the request (CWE-400).
            std::io::Read::read_to_end(
                &mut std::io::Read::take(std::io::stdin().lock(), nxdb::op::MAX_REQUEST_BYTES as u64 + 1),
                &mut req,
            )
            .map_err(|_| rt("cannot read the request".to_string()))?;
            let a = nxdb::op::answer(Path::new(d), &req, write);
            say(&format!("{a}\n")).map_err(rt)?;
            if a["ok"] == true {
                Ok(())
            } else {
                Err((1, "refused".to_string()))
            }
        }
        Some("stats") => {
            // NXDB-52: read-only: topics, documents, partitions, generation, cached links.
            let d = args.get(2).ok_or_else(|| usage("store stats needs a store folder"))?;
            let st = store::Store::open_with(Path::new(d), 0, sliced::SlicedUse::OneShot).map_err(rt)?;
            print(&st.stats()).map_err(rt)
        }
        Some("passages") => {
            // NXDB-52: read-only: one page of documents (id, topic, citation, preview), to pick one to forget.
            let d = args
                .get(2)
                .ok_or_else(|| usage("store passages needs a store folder"))?;
            let limit = bounded_flag(args, "--limit", 50, 1, store::MAX_PASSAGES_PAGE as u64)? as usize;
            let offset = bounded_flag(args, "--offset", 0, 0, store::MAX_PASSAGES_OFFSET as u64)? as usize;
            let st = store::Store::open_with(Path::new(d), 0, sliced::SlicedUse::OneShot).map_err(rt)?;
            print(&st.passages(flag(args, "--topic"), limit, offset).map_err(rt)?).map_err(rt)
        }
        Some("compact") => {
            let d = Path::new(args.get(2).ok_or_else(|| usage("store compact needs a store folder"))?);
            let reslice = !args.iter().any(|a| a == "--no-slice");
            let files = |d: &Path| {
                ["router.nxdbp", "ids.nxdbp", sliced::SLICED_FILE]
                    .iter()
                    .map(|f| file_len(&d.join(f)))
                    .sum::<u64>()
            };
            let log = d.join(store::LOG_FILE);
            let logged = file_len(&log);
            let charge = wear_begin_edit(args, d, files(d).saturating_mul(3) / 2 + (16 << 20))?;
            let r = store::compact(d, reslice).map_err(rt)?;
            // The new files, and the entry added to the edit log.
            let wrote = files(d).saturating_add(file_len(&log).saturating_sub(logged));
            wear_end(charge, if r.compacted { wrote } else { 0 });
            print(&r).map_err(rt)
        }
        Some("index-ids") => {
            let d = args
                .get(2)
                .ok_or_else(|| usage("store index-ids needs a store folder"))?;
            print(&store::index_ids(Path::new(d)).map_err(rt)?).map_err(rt)
        }
        Some("history") => {
            // NXDB-40b: read-only time travel over the edit log: what the store had learned at a moment
            // (`--at YYYY-MM-DDTHH:MM:SSZ` or milliseconds since 1970; default now) and what changed since.
            let d = args.get(2).ok_or_else(|| usage("store history needs a store folder"))?;
            let at = match flag(args, "--at") {
                None => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|t| t.as_millis() as u64)
                    .unwrap_or(0),
                Some(v) => store::parse_moment(v)
                    .ok_or_else(|| usage("--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970"))?,
            };
            let h = store::history_at(Path::new(d), at).map_err(rt)?;
            print(&h).map_err(rt)?;
            store::log_fault(h.first_bad_line, h.missing_edits).map_or(Ok(()), |e| Err(rt(e)))
        }
        Some("log") => {
            // NXDB-35b: read-only: verify the edit log's hash chain and show the last entries.
            let d = args.get(2).ok_or_else(|| usage("store log needs a store folder"))?;
            let last = bounded_flag(args, "--last", 20, 0, 100_000)? as usize;
            let r = store::read_log(Path::new(d), last).map_err(rt)?;
            print(&r).map_err(rt)?;
            store::log_fault(r.first_bad_line, r.missing_edits).map_or(Ok(()), |e| Err(rt(e)))
        }
        Some("edit-bench") => {
            // NXDB-34 / 35 benchmark; EDITS the store (use a copy).
            let d = args
                .get(2)
                .ok_or_else(|| usage("store edit-bench needs a store folder (a copy)"))?;
            let c = args
                .get(3)
                .ok_or_else(|| usage("store edit-bench needs the corpus file"))?;
            let n = bounded_flag(args, "--n", 200, 1, 10_000)? as usize;
            let r = store::edit_bench(Path::new(d), Path::new(c), n, ram, sliced_flag(args)?).map_err(rt)?;
            print(&r).map_err(rt)
        }
        _ => unreachable!(),
    }
}

/// Runs `nxdb serve` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_serve(args: &[String]) -> Result<(), (u8, String)> {
    {
        let root = args
            .get(1)
            .map(Path::new)
            .ok_or_else(|| usage("serve needs <store_dir>"))?;
        let addr_str = flag(args, "--addr").unwrap_or("127.0.0.1:8787");
        // SECURITY: prefer NXDB_SERVE_TOKEN; a --token value is visible to other local users in the process
        // list (CWE-214), so it is kept only for quick local tests.
        let tok = flag(args, "--token")
            .map(str::to_string)
            .or_else(|| std::env::var("NXDB_SERVE_TOKEN").ok())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| usage("serve needs NXDB_SERVE_TOKEN (or --token <tok>)"))?;
        // NXDB-64b: TLS 1.3 when both PEM files are given; plain HTTP only on a loopback address.
        let tls = match (flag(args, "--tls-cert"), flag(args, "--tls-key")) {
            (Some(c), Some(k)) => {
                warn_open_tls_key(Path::new(k));
                Some(serve::tls_server_config(Path::new(c), Path::new(k)).map_err(rt)?)
            }
            (None, None) => None,
            _ => return Err(usage("serve needs both --tls-cert and --tls-key, or neither")),
        };
        let max_conns = match num::<usize>(args, "--max-conns").map_err(|e| usage(&e))? {
            None => serve::DEFAULT_MAX_CONNS,
            Some(n) if (1..=serve::MAX_CONNS_CEILING).contains(&n) => n,
            Some(_) => return Err(usage("--max-conns must be in 1..=4096")),
        };
        let listener = std::net::TcpListener::bind(addr_str).map_err(|e| rt(format!("bind {addr_str}: {e}")))?;
        let mut tokens = vec![serve::TokenPolicy {
            token: tok,
            role: serve::Role::Admin,
            max_rpm: 120,
        }];
        // NXDB-58.40: an optional read-only token (list / fetch / query; never publish), from the environment
        // only, so it never shows in the process list (CWE-214).
        if let Some(r) = std::env::var("NXDB_SERVE_READER_TOKEN").ok().filter(|t| !t.is_empty()) {
            if tokens.iter().any(|t| t.token == r) {
                return Err(usage("NXDB_SERVE_READER_TOKEN must differ from the admin token"));
            }
            tokens.push(serve::TokenPolicy {
                token: r,
                role: serve::Role::Reader,
                max_rpm: 600,
            });
        }
        // SECURITY: a token that can be guessed is refused where other machines can reach the server and warned
        // about on this machine (CWE-521); the address is the bound one, whatever name --addr was given as.
        let bound = listener.local_addr().map_err(|e| rt(format!("listener: {e}")))?;
        for (t, name) in tokens.iter().zip(["the admin token", "the reader token"]) {
            if let Some(w) = serve::check_token(&bound, name, &t.token).map_err(|e| usage(&e))? {
                eprintln!("nxdb serve: warning: {w}");
            }
        }
        // Audit 2026-12-19 multi-tenant: each tenant token reaches only its own folder, with its own quotas.
        // SECURITY: the file holds token digests, never tokens (CWE-256); validated before the server starts.
        let tenants = match flag(args, "--tenants") {
            Some(f) => {
                let own: Vec<[u8; 32]> = tokens
                    .iter()
                    .map(|t| nxdb::serve_tenants::token_digest(&t.token))
                    .collect();
                nxdb::serve_tenants::load(Path::new(f), root, &own).map_err(|e| usage(&e))?
            }
            None => Vec::new(),
        };
        // A folder without a usable store would answer every question with an error: say so now (CWE-636). A
        // tenant's damaged store must not stop the others, so it only gives a warning. With tenants, packs, records
        // or lists to serve, the server's own folder may be without a store.
        let other = !tenants.is_empty()
            || ["--packs", "--embodied", "--receipt-log-key", "--revocations-key"]
                .iter()
                .any(|o| args.iter().any(|a| a == o));
        if let Some(w) = serve::check_root(root, other).map_err(rt)? {
            eprintln!("nxdb serve: warning: {w}");
        }
        for t in &tenants {
            if let Some(w) = serve::check_root(&t.root, true).unwrap_or_else(Some) {
                eprintln!("nxdb serve: warning: tenant {}: {w}", t.name);
            }
        }
        let cfg = serve::ServeConfig {
            root: root.to_path_buf(),
            tokens,
            tls,
            max_conns,
            // NXDB-58.40: pack commons only when asked for; NEXUS_REQUIRE_PQ refuses Ed25519-only packs.
            packs: args.iter().any(|a| a == "--packs"),
            // NXDB-58.W2 / W13: body directory and reputation book, only when asked for (NIST CM-7).
            embodied: args.iter().any(|a| a == "--embodied"),
            count_uses: args.iter().any(|a| a == "--count-uses"),
            pack_policy: nxdb::body_pack::Policy::from_env(),
            warn_k: match num::<usize>(args, "--warn-k").map_err(|e| usage(&e))? {
                None => 0,
                Some(k) if (nxdb::serve_votes::MIN_WARN_K..=1000).contains(&k) => k,
                Some(_) => return Err(usage("--warn-k must be in 3..=1000")),
            },
            // EMB-46 / EMB-47 witness: pinned master public keys (64 lowercase hex); routes off when unset.
            receipt_log_key: match flag(args, "--receipt-log-key") {
                Some(k) if nxdb::serve_witness::valid_key(k) => Some(k.to_string()),
                Some(_) => return Err(usage("--receipt-log-key needs 64 lowercase hex characters")),
                None => None,
            },
            revocations_key: match flag(args, "--revocations-key") {
                Some(k) if nxdb::serve_witness::valid_key(k) => Some(k.to_string()),
                Some(_) => return Err(usage("--revocations-key needs 64 lowercase hex characters")),
                None => None,
            },
            tenants,
        };
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve::run_server(listener, cfg, stop).map_err(rt)
    }
    // NIST AU-9 / AU-10: walk a serve audit log's hash chain. Exit 1 (runtime error) on a break, so scripts and
    // cron jobs notice; the head is printed so it can be recorded off-host, and --head checks that one still there.
}

/// Runs `nxdb serve-audit` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_serve_audit(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("verify") => {
            let f = args
                .get(2)
                .ok_or_else(|| usage("serve-audit verify needs <audit.jsonl>"))?;
            let head = head_flag(args).map_err(|e| usage(&e))?;
            let r = nxdb::audit_chain::verify_with(Path::new(f), head.as_ref())
                .map_err(|e| rt(format!("audit log: {e}")))?;
            say(&(serde_json::to_string(&r).map_err(|e| rt(e.to_string()))? + "\n")).map_err(rt)?;
            match (r.broken_at, r.head_found) {
                (Some(n), _) => Err(rt(format!("audit chain broken at line {n}"))),
                (None, Some(false)) => Err(rt(
                    "the given head is not in this log: lines were cut off its end, or its last lines were changed; \
                         compare it with a backup"
                        .into(),
                )),
                (None, _) => Ok(()),
            }
        }
        _ => Err(usage("serve-audit verify <audit.jsonl> [--head HEX]")),
    }
}

/// Runs `nxdb serve-tenants` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_serve_tenants(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        // SECURITY: the token comes from stdin, never argv, so it does not show in the process list (CWE-214);
        // only its digest is printed.
        Some("digest") => {
            use std::io::{BufRead, Read};
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .take(4096)
                .read_line(&mut line)
                .map_err(|e| rt(format!("stdin: {e}")))?;
            let tok = line.trim_end_matches(['\r', '\n']);
            if tok.is_empty() {
                return Err(usage("serve-tenants digest reads one non-empty token on stdin"));
            }
            // SECURITY: the server sees only the digest later, so this is the one place where a token that can be
            // guessed can still be noticed (CWE-521). The digest is printed all the same: stdout stays as it was.
            if tok.chars().count() < serve::MIN_TOKEN_CHARS {
                eprintln!(
                    "nxdb serve-tenants: warning: this token has fewer than {} characters and can be guessed; \
                 make one with: openssl rand -hex 32",
                    serve::MIN_TOKEN_CHARS
                );
            }
            say(&(nxdb::serve_tenants::token_digest_hex(tok) + "\n")).map_err(rt)?;
            Ok(())
        }
        Some("check") => {
            let f = args
                .get(2)
                .ok_or_else(|| usage("serve-tenants check needs <tenants.json> <store_dir>"))?;
            let root = args
                .get(3)
                .ok_or_else(|| usage("serve-tenants check needs <tenants.json> <store_dir>"))?;
            // The server's own tokens, when set here, are checked for reuse exactly as `serve` will.
            let own: Vec<[u8; 32]> = ["NXDB_SERVE_TOKEN", "NXDB_SERVE_READER_TOKEN"]
                .iter()
                .filter_map(|k| std::env::var(k).ok().filter(|t| !t.is_empty()))
                .map(|t| nxdb::serve_tenants::token_digest(&t))
                .collect();
            let t = nxdb::serve_tenants::load(Path::new(f), Path::new(root), &own).map_err(rt)?;
            let out: Vec<serde_json::Value> = t
                .iter()
                .map(|t| {
                    serde_json::json!({"name": t.name, "root": t.root, "tokens": t.tokens.len(),
                    "max_rpm": t.max_rpm, "max_bytes_per_hour": t.max_bytes_per_hour,
                    "max_inflight": t.max_inflight})
                })
                .collect();
            print(&serde_json::json!({"ok": true, "tenants": out})).map_err(rt)
        }
        _ => Err(usage("serve-tenants needs digest or check")),
    }
}

/// Runs `nxdb replica` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_replica(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("catalog") => {
            let dir = args
                .get(2)
                .map(Path::new)
                .ok_or_else(|| usage("replica catalog needs <dir>"))?;
            let gen = num::<u64>(args, "--gen").map_err(|e| usage(&e))?.unwrap_or(1);
            let cat = replica::build_primary_catalog(dir, gen).map_err(rt)?;
            print(&cat).map_err(rt)
        }
        Some("sync") => {
            let pri = args
                .get(2)
                .map(Path::new)
                .ok_or_else(|| usage("replica sync needs <primary> <replica>"))?;
            let rep = args
                .get(3)
                .map(Path::new)
                .ok_or_else(|| usage("replica sync needs <primary> <replica>"))?;
            print(&replica::sync_replica(pri, rep).map_err(rt)?).map_err(rt)
        }
        // NXDB-65 for the pack commons: copy a primary's signed packs (and its revocation mirror) into a local
        // store; every pack is re-hashed and fully verified here, the primary is not trusted.
        Some("pull-packs") => {
            let dest = args
                .get(2)
                .map(Path::new)
                .ok_or_else(|| usage("replica pull-packs needs <store_dir>"))?;
            let from = flag(args, "--from").ok_or_else(|| usage("replica pull-packs needs --from HOST:PORT"))?;
            let addr: std::net::SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(from)
                .map_err(|e| rt(format!("--from {from}: {e}")))?
                .next()
                .ok_or_else(|| usage("--from resolves to no address"))?;
            // Before the first pack is copied, so that a refused line has done nothing.
            let list_key = flag(args, "--revocations-key");
            if list_key.is_some_and(|k| !nxdb::serve_witness::valid_key(k)) {
                return Err(usage("--revocations-key needs 64 lowercase hex characters"));
            }
            // SECURITY: token from the environment only (CWE-214).
            let tok = std::env::var("NXDB_PULL_TOKEN")
                .ok()
                .filter(|t| !t.is_empty())
                .ok_or_else(|| usage("replica pull-packs needs NXDB_PULL_TOKEN"))?;
            let cli = match flag(args, "--tls-ca") {
                Some(ca) => {
                    let name =
                        flag(args, "--server-name").unwrap_or_else(|| from.rsplit_once(':').map_or(from, |x| x.0));
                    nxdb::serve::NxdbClient::with_tls(
                        addr,
                        name,
                        tok,
                        nxdb::serve::tls_client_config(Path::new(ca)).map_err(rt)?,
                    )
                    .map_err(rt)?
                }
                // SECURITY: plain HTTP only to a loopback primary (the token must not cross a network in clear).
                None if addr.ip().is_loopback() => nxdb::serve::NxdbClient::new(addr, tok),
                None => return Err(usage("replica pull-packs needs --tls-ca for a non-loopback primary")),
            };
            let rep = nxdb::serve_packs::pull(&cli, dest, nxdb::body_pack::Policy::from_env()).map_err(rt)?;
            let mut out = serde_json::to_value(&rep).map_err(|e| rt(e.to_string()))?;
            if let Some(k) = list_key {
                let (doc, issued_at) = cli.revocations(k).map_err(rt)?;
                let body = serde_json::to_vec(&doc).map_err(|e| rt(e.to_string()))?;
                // SECURITY: a list from the future is an error here too (`list_from_future`), never kept (CWE-672).
                let now = nxdb::body_receipts::now_ms();
                let kept = match nxdb::serve_witness::post_revocations(dest, &body, k, now) {
                    Ok(_) => true,
                    Err("stale_list") => false,
                    Err(e) => return Err(rt(e.to_string())),
                };
                out["revocations"] = serde_json::json!({ "issued_at": issued_at, "updated": kept });
            }
            print(&out).map_err(rt)?;
            // A script that keeps a replica must see that it is not whole (CWE-754).
            not_all(&[(
                rep.refused,
                "packs of the primary were not copied: they could not be fetched, or did not pass the checks here",
            )])
        }
        _ => Err(usage("replica needs catalog, sync or pull-packs")),
    }
}

/// Runs `nxdb lessons` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_lessons(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        // NXDB-55: the LRN-parity experience memory of a store (catdb `nexus-catdb lesson ...` equivalents).
        Some(
            sub @ ("record-failure" | "record-fix" | "verify" | "lookup" | "list" | "stats" | "compact" | "similar"
            | "fixes" | "delete" | "merge-families" | "import-history" | "digest" | "fold"),
        ) => lessons_cli(sub, args),
        Some("query") => {
            let dir = args
                .get(2)
                .map(Path::new)
                .ok_or_else(|| usage("lessons query needs <dir> <query>"))?;
            let q = args.get(3).ok_or_else(|| usage("lessons query needs <dir> <query>"))?;
            if !dir.is_dir() {
                return Err(rt(no_folder("", &args[2])));
            }
            // A question makes no folder and no file, also where there are no lessons yet.
            let st = lessons::LessonStore::read_only(dir);
            print(&st.query_for_chat(q, 10).map_err(rt)?).map_err(rt)
        }
        _ => Err(usage(
            "lessons needs record-failure, record-fix, verify, lookup, list, similar, fixes, stats, digest, \
         compact, fold, delete, merge-families, import-history or query",
        )),
    }
}

/// Runs `nxdb tiers` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_tiers(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("verify-seals") => {
            let dir = args
                .get(2)
                .map(Path::new)
                .ok_or_else(|| usage("tiers verify-seals needs <dir>"))?;
            if !dir.is_dir() {
                return Err(rt(no_folder("", &args[2])));
            }
            // Correctness: "0 seals verified" for a folder without such a store would read like a passed check.
            let st = tiers::TierStore::open_existing(dir).map_err(rt)?.ok_or_else(|| {
                rt("there is no tiers.json, so there is no chain of seals to check. This command is for the earlier kind \
                    of tier folder; for a store with tiers use `nxdb store tiers <store> verify`"
                    .into())
            })?;
            let count = st.verify_seal_chain().map_err(rt)?;
            print(&serde_json::json!({"verified_seals": count})).map_err(rt)
        }
        _ => Err(usage("tiers needs verify-seals")),
    }
}

/// Runs `nxdb engram` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_engram(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("put") => {
            let path = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("engram put needs <store.nxengm> <key> <value>"))?,
            );
            let key_raw = args.get(3).ok_or_else(|| usage("engram put needs <key>"))?;
            let val_arg = args.get(4).ok_or_else(|| usage("engram put needs <value-or-@file>"))?;
            let key = engram_nvme_table::parse_engram_key(key_raw).map_err(|e| usage(&e))?;
            let payload = if let Some(fp) = val_arg.strip_prefix('@') {
                // SECURITY: cap enforced on the read itself (CWE-367, CWE-400).
                match read_capped_bytes(fp, engram_nvme_table::MAX_PAYLOAD_BYTES as u64) {
                    Ok(b) => b,
                    Err(CapErr::TooBig) => return Err(usage("engram payload file exceeds 16 MiB cap")),
                    Err(CapErr::Io) => return Err(rt("cannot read engram payload file".into())),
                }
            } else {
                val_arg.as_bytes().to_vec()
            };
            let mut store = if path.exists() {
                engram_nvme_table::ColdNvmeEngramStore::load_from_path(path).map_err(rt)?
            } else {
                engram_nvme_table::ColdNvmeEngramStore::new()
            };
            store.put_checked(key, payload).map_err(rt)?;
            let report = store.save_to_path(path).map_err(rt)?;
            print(&report).map_err(rt)
        }
        Some("get") => {
            let path = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("engram get needs <store.nxengm> <key>"))?,
            );
            let key_raw = args.get(3).ok_or_else(|| usage("engram get needs <key>"))?;
            let key = engram_nvme_table::parse_engram_key(key_raw).map_err(|e| usage(&e))?;
            let hit = engram_nvme_table::ColdNvmeEngramStore::lookup_on_disk(path, key).map_err(rt)?;
            match hit {
                Some(bytes) => {
                    let utf8 = std::str::from_utf8(&bytes).ok().map(str::to_string);
                    print(&serde_json::json!({
                        "found": true,
                        "key_hash": key,
                        "bytes_len": bytes.len(),
                        "utf8": utf8,
                    }))
                    .map_err(rt)
                }
                None => print(&serde_json::json!({
                    "found": false,
                    "key_hash": key,
                }))
                .map_err(rt),
            }
        }
        Some("inspect") => {
            let path = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("engram inspect needs <store.nxengm>"))?,
            );
            let info = engram_nvme_table::ColdNvmeEngramStore::inspect_path(path).map_err(rt)?;
            print(&info).map_err(rt)
        }
        _ => Err(usage("engram needs put, get or inspect")),
    }
}

/// Runs `nxdb catdb-bridge` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_catdb_bridge(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("export") => {
            let store_dir = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("catdb-bridge export needs <store-dir> <out.json>"))?,
            );
            let out_path = Path::new(
                args.get(3)
                    .ok_or_else(|| usage("catdb-bridge export needs <out.json>"))?,
            );
            let max_snip = num::<usize>(args, "--max-snippet")
                .map_err(|e| usage(&e))?
                .unwrap_or(4096);
            let manifest = catdb_bridge::bridge_nxdb_store_dir(store_dir, max_snip).map_err(rt)?;
            manifest.save_atomic(out_path).map_err(rt)?;
            print(&serde_json::json!({
                "schema": manifest.schema,
                "source_nxdb_id": manifest.source_nxdb_id,
                "categories": manifest.categories.len(),
                "manifest_sha256": manifest.manifest_sha256,
            }))
            .map_err(rt)
        }
        Some("query") => {
            let manifest_path = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("catdb-bridge query needs <manifest.json>"))?,
            );
            let prefix = flag(args, "--prefix").unwrap_or("");
            let keyword = flag(args, "--keyword").unwrap_or("");
            let manifest = catdb_bridge::DbrtBridgeManifest::load_from_path(manifest_path).map_err(rt)?;
            // SECURITY: the manifest digest is unkeyed (corruption check only); with --store every entry is
            // checked against that store's verified partitions before any hit is shown (CWE-345).
            if let Some(store) = flag(args, "--store") {
                manifest.verify_against_store(Path::new(store)).map_err(rt)?;
            }
            let hits = catdb_bridge::query_catdb_bridge(&manifest, prefix, keyword);
            print(&hits).map_err(rt)
        }
        _ => Err(usage("catdb-bridge needs export or query")),
    }
}

// NXDB-43 (PC-NXDB-43-1): route one request over an OpenAI `tools[]` file and print the chosen names, so a
// benchmark (nexus-engine tool_loop_bench.py --route) can send a model only the tools the request needs.
// Read-only: never runs a tool. The file and the request are untrusted text (tools.rs caps and allow-lists).
/// Runs `nxdb tools` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_tools(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("route") => {
            let file = args.get(2).ok_or_else(|| usage("tools route needs <tools.json>"))?;
            let request = flag(args, "--request").ok_or_else(|| usage("tools route needs --request TEXT"))?;
            // PC-NXDB-43-1b: default recall. On the PC it matched all-tools on every model (5/5 calls, answers
            // equal) at -59 % prompt tokens; lean (-70 %) lost one Qwen2.5-Coder-7B call that came back as XML-ish
            // text. Lean stays available with --mode lean.
            let mode = match flag(args, "--mode").unwrap_or("recall") {
                "lean" => nxdb::tools::RecallMode::Lean,
                "recall" => nxdb::tools::RecallMode::Recall,
                "all" => nxdb::tools::RecallMode::All,
                _ => return Err(usage("tools route --mode must be lean, recall or all")),
            };
            let called: Vec<&str> = flag(args, "--called")
                .map(|c| c.split(',').filter(|n| !n.is_empty()).collect())
                .unwrap_or_default();
            // SECURITY: bounded read of an untrusted file (CWE-400): 16 MiB covers 4,096 cards of 4 KiB.
            let meta = std::fs::metadata(file).map_err(|_| rt("cannot read the tools file".to_string()))?;
            if meta.len() > 16 * 1024 * 1024 {
                return Err(rt("tools file is larger than 16 MiB".to_string()));
            }
            let text = std::fs::read_to_string(file).map_err(|_| rt("cannot read the tools file".to_string()))?;
            let v: serde_json::Value =
                serde_json::from_str(&text).map_err(|_| rt("tools file is not JSON".to_string()))?;
            let cat = nxdb::tools::ToolCatalog::from_json_array(&v).map_err(rt)?;
            // PC-NXDB-43-1: default cap 64 = the NEXUS runtime's MAX_TOOL_DEFS (more is HTTP 400); 0 = no cap.
            let max_tools = num::<usize>(args, "--max-tools").map_err(|e| usage(&e))?.unwrap_or(64);
            let (sel, capped) = cat.route_capped(request, &called, mode, max_tools);
            let all: Vec<String> = cat.cards().iter().map(|c| c.name.clone()).collect();
            print(&serde_json::json!({
                "names": sel.names,
                "all_kept": sel.all_kept,
                "kept_called": sel.kept_called,
                "capped": capped,
                "top_score": sel.top_score,
                "tools_total": all.len(),
                "prompt_bytes_all": cat.prompt_bytes(&all),
                "prompt_bytes_selected": cat.prompt_bytes(&sel.names),
            }))
            .map_err(rt)
        }
        _ => Err(usage(
            "tools needs: route <tools.json> --request TEXT [--mode lean|recall|all] [--called a,b] [--max-tools N]",
        )),
    }
}

/// Runs `nxdb bandwidth-plan` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_bandwidth_plan(args: &[String]) -> Result<(), (u8, String)> {
    let req_raw = args.get(1).ok_or_else(|| usage("bandwidth-plan needs <required-gb>"))?;
    let required_gb: f64 = req_raw
        .parse()
        .map_err(|_| usage("bandwidth-plan <required-gb> must be a number"))?;
    let devices = match flag(args, "--devices") {
        Some(dev_file) => bandwidth_aware_planner::load_devices_json(Path::new(dev_file)).map_err(rt)?,
        None => bandwidth_aware_planner::default_host_tier_profile(),
    };
    let report = bandwidth_aware_planner::plan_bandwidth_tiers(&devices, required_gb).map_err(rt)?;
    print(&report).map_err(rt)
}

/// Computes lowercase SHA-256 hex digest of an in-memory buffer for `RS(8,4)` CLI receipts.
fn sha256_hex_slice(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Shared `RS(8,4)` encode + 4-shard-loss bit-identical reconstruct helper calling `square_gate_and_v71`.
fn run_rs84_roundtrip(
    payload: &[u8],
    dropped_4: [usize; square_gate_and_v71::RS84_PARITY_SHARDS],
) -> Result<serde_json::Value, (u8, String)> {
    use std::time::Instant;
    let k = square_gate_and_v71::RS84_DATA_SHARDS;
    let n = square_gate_and_v71::RS84_TOTAL_SHARDS;
    let original_bytes = payload.len();
    let shard_bytes = original_bytes.div_ceil(k);
    let padded_bytes = shard_bytes
        .checked_mul(k)
        .ok_or_else(|| rt("rs84 payload size overflow".into()))?;
    let mut padded = Vec::with_capacity(padded_bytes);
    padded.extend_from_slice(payload);
    padded.resize(padded_bytes, 0u8);

    let data_refs: Vec<&[u8]> = (0..k)
        .map(|i| &padded[i * shard_bytes..(i + 1) * shard_bytes])
        .collect();

    let t0 = Instant::now();
    let encoded = square_gate_and_v71::rs84_encode(&data_refs).map_err(|e| rt(format!("rs84 encode failed: {e:?}")))?;
    let encode_secs = t0.elapsed().as_secs_f64().max(1e-9);

    let mut survived: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
    for idx in dropped_4 {
        if idx >= n {
            return Err(rt("rs84 dropped index out of range".into()));
        }
        survived[idx] = None;
    }

    let t1 = Instant::now();
    let rebuilt =
        square_gate_and_v71::rs84_reconstruct(&survived).map_err(|e| rt(format!("rs84 reconstruct failed: {e:?}")))?;
    let reconstruct_secs = t1.elapsed().as_secs_f64().max(1e-9);

    let mut rebuilt_bytes = Vec::with_capacity(padded_bytes);
    for shard in rebuilt.iter().take(k) {
        rebuilt_bytes.extend_from_slice(shard);
    }
    rebuilt_bytes.truncate(original_bytes);

    let rebuild_4_bit_identical = encoded.iter().zip(rebuilt.iter()).all(|(a, b)| a == b) && rebuilt_bytes == payload;
    let original_sha256 = sha256_hex_slice(payload);
    let rebuilt_sha256 = sha256_hex_slice(&rebuilt_bytes);
    let mb = (original_bytes as f64) / (1024.0 * 1024.0);
    let encode_mb_per_s = mb / encode_secs;
    let reconstruct_mb_per_s = mb / reconstruct_secs;

    // Also verify 5-shard loss fails closed (`RsTooManyMissingShards`).
    let mut survived_5_lost: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
    for slot in survived_5_lost
        .iter_mut()
        .take(square_gate_and_v71::RS84_PARITY_SHARDS + 1)
    {
        *slot = None;
    }
    let dropped_5_rejected = matches!(
        square_gate_and_v71::rs84_reconstruct(&survived_5_lost),
        Err(square_gate_and_v71::V71Error::RsTooManyMissingShards {
            missing: 5,
            max_missing: 4
        })
    );

    Ok(serde_json::json!({
        "schema": "nxdb.wave_n11.rs84_cli_receipt.v1",
        "codec": "RS(8,4) Cauchy GF(2^8) 0x11d",
        "original_bytes": original_bytes,
        "padded_bytes": padded_bytes,
        "shard_bytes": shard_bytes,
        "data_shards": k,
        "parity_shards": square_gate_and_v71::RS84_PARITY_SHARDS,
        "total_shards": n,
        "expansion_ratio": (n as f64) / (k as f64),
        "dropped_4_indices": dropped_4,
        "rebuild_4_bit_identical": rebuild_4_bit_identical,
        "dropped_5_rejected": dropped_5_rejected,
        "encode_ms": encode_secs * 1_000.0,
        "reconstruct_ms": reconstruct_secs * 1_000.0,
        "encode_mb_per_s": encode_mb_per_s,
        "reconstruct_mb_per_s": reconstruct_mb_per_s,
        "original_sha256": original_sha256,
        "rebuilt_sha256": rebuilt_sha256,
        "ok": rebuild_4_bit_identical && dropped_5_rejected && original_sha256 == rebuilt_sha256,
    }))
}

/// Runs `nxdb rs84-selfcheck` calling `square_gate_and_v71`'s systematic Cauchy `RS(8,4)` codec.
#[inline(never)]
fn cmd_rs84_selfcheck() -> Result<(), (u8, String)> {
    // Deterministic 256 KiB payload (8 shards x 32 KiB) for fast, repeatable throughput measurement.
    let payload_len = square_gate_and_v71::RS84_DATA_SHARDS * 32 * 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(131)).wrapping_add(i >> 8).wrapping_add(0x5A)) as u8)
        .collect();
    let report = run_rs84_roundtrip(&payload, [0, 3, 7, 10])?;
    let ok = report.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
    print(&report).map_err(rt)?;
    if ok {
        Ok(())
    } else {
        Err(rt("rs84 self-check failed".into()))
    }
}

/// Runs `nxdb rs84-file <path>` with symlink rejection (`CWE-59`) and bounded 64 MiB handle read (`CWE-367`, `CWE-400`).
#[inline(never)]
fn cmd_rs84_file(args: &[String]) -> Result<(), (u8, String)> {
    const MAX_RS84_FILE_BYTES: usize = 64 << 20;
    let path = args.get(1).ok_or_else(|| usage("rs84-file needs <path>"))?;
    let bytes = read_file_capped(path, MAX_RS84_FILE_BYTES).map_err(rt)?;
    let mut report = run_rs84_roundtrip(&bytes, [1, 4, 6, 11])?;
    let safe_name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().replace(|c: char| c.is_control(), "?"))
        .unwrap_or_else(|| "file".to_string());
    report["file_name"] = serde_json::Value::String(safe_name);
    let ok = report.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
    print(&report).map_err(rt)?;
    if ok {
        Ok(())
    } else {
        Err(rt("rs84 file verification failed".into()))
    }
}

/// Runs `nxdb kv2-verify` executing `Nexus-KV2` asymmetric 2-bit KV + QJL sketch + exact-span anchor checks.
#[inline(never)]
fn cmd_kv2_verify() -> Result<(), (u8, String)> {
    let receipt = wave_n11_kv2_and_physics::kv2_self_verify().map_err(|e| rt(format!("kv2-verify failed: {e}")))?;
    let ok = receipt.all_ok;
    print(&receipt).map_err(rt)?;
    if ok {
        Ok(())
    } else {
        Err(rt("kv2-verify reported a failed invariant".into()))
    }
}

/// Parses a required finite strictly positive `f64` flag for `nxdb physics-check`.
fn req_pos_f64(args: &[String], name: &str) -> Result<f64, (u8, String)> {
    let val = num::<f64>(args, name)
        .map_err(|e| usage(&e))?
        .ok_or_else(|| usage(&format!("physics-check needs {name}")))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(usage(&format!("{name} must be a finite number > 0")));
    }
    Ok(val)
}

/// Runs `nxdb physics-check` evaluating Kai's 4-question Pre-Download Physics & `AirLLM`-trap check.
#[inline(never)]
fn cmd_physics_check(args: &[String]) -> Result<(), (u8, String)> {
    let input = wave_n11_kv2_and_physics::PhysicsCheckInput {
        active_gib: req_pos_f64(args, "--active-gib")?,
        total_gib: req_pos_f64(args, "--total-gib")?,
        ssd_gbps: req_pos_f64(args, "--ssd-gbps")?,
        ram_gbps: req_pos_f64(args, "--ram-gbps")?,
        pcie_gbps: req_pos_f64(args, "--pcie-gbps")?,
        host_ram_gib: req_pos_f64(args, "--host-ram-gib")?,
        workload: wave_n11_kv2_and_physics::PhysicsWorkload::InteractiveChat,
        is_sparse_moe: false,
    };
    let assessment =
        wave_n11_kv2_and_physics::evaluate_pre_download_physics(&input).map_err(|e| usage(&e.to_string()))?;
    print(&assessment).map_err(rt)
}

/// Runs `nxdb topic-guard` (`#[inline(never)]` keeps Windows debug stack frames small).
#[inline(never)]
fn cmd_topic_guard(args: &[String]) -> Result<(), (u8, String)> {
    match args.get(1).map(String::as_str) {
        Some("define") => {
            let gpath = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("topic-guard define needs <guards.json> <topic-id> <kw1,kw2>"))?,
            );
            let topic_id = args
                .get(3)
                .ok_or_else(|| usage("topic-guard define needs <topic-id>"))?;
            let kw_csv = args.get(4).ok_or_else(|| usage("topic-guard define needs <kw1,kw2>"))?;
            let enabled = !args.iter().any(|a| a == "--disabled");
            let keywords: Vec<String> = kw_csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            // SECURITY: held until the change is saved, so that no other command writes an older list back (CWE-362).
            let _lock = adaptive_io_and_guards::lock_guard_file(gpath).map_err(rt)?;
            let mut reg = adaptive_io_and_guards::TopicSafetyGuardRegistry::load_from_path(gpath, true).map_err(rt)?;
            let before = reg.guard(topic_id).cloned();
            let kept = match reg.define_guard(topic_id, enabled, keywords) {
                Ok(kept) => kept,
                Err(e) => return Err(rt(topic_guard_refused(gpath, "define", topic_id, e))),
            };
            let after = reg
                .guard(topic_id)
                .cloned()
                .ok_or_else(|| rt("the topic was not defined".into()))?;
            reg.to_file_bytes().map_err(rt)?; // too large to be read again: refused before the log line
                                              // SECURITY: NIST AU-2 / AU-5 — the change is logged before it is saved; no log line, no change.
            adaptive_io_and_guards::audit_guard_change(gpath, "define", before.as_ref(), &after).map_err(rt)?;
            reg.save_atomic(gpath).map_err(rt)?;
            warn_topic_guards(&reg);
            let mut out = serde_json::json!({"topic_id": topic_id, "enabled": enabled, "words": after.keywords.len(),
            "total_guards": reg.list_guards().len()});
            if kept > 0 {
                out["note"] =
                    format!("the word list of the locked topic only grows: {kept} earlier word(s) kept").into();
            }
            print(&out).map_err(rt)
        }
        Some("toggle") => {
            let gpath = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("topic-guard toggle needs <guards.json> <topic-id> (--enable|--disable)"))?,
            );
            let topic_id = args
                .get(3)
                .ok_or_else(|| usage("topic-guard toggle needs <topic-id>"))?;
            let enable = if args.iter().any(|a| a == "--enable") {
                true
            } else if args.iter().any(|a| a == "--disable") {
                false
            } else {
                return Err(usage("topic-guard toggle needs --enable or --disable"));
            };
            // Optional expiry of a disable: 1..=720 hours (30 days), so a switch-off is not forgotten.
            let until = match flag(args, "--for-hours") {
                None => None,
                Some(_) if enable => return Err(usage("--for-hours goes with --disable")),
                Some(h) => {
                    let h: u64 = h
                        .parse()
                        .ok()
                        .filter(|h| (1..=720).contains(h))
                        .ok_or_else(|| usage("--for-hours must be 1..720"))?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|e| rt(e.to_string()))?;
                    Some(now.as_millis() as u64 + h * 3_600_000)
                }
            };
            // Before the lock, so that a mistyped file name leaves no lock file behind.
            if !gpath.exists() {
                return Err(rt("topic guard file does not exist".into()));
            }
            // SECURITY: held until the change is saved, so that no other command writes an older list back (CWE-362).
            let _lock = adaptive_io_and_guards::lock_guard_file(gpath).map_err(rt)?;
            let mut reg = adaptive_io_and_guards::TopicSafetyGuardRegistry::load_from_path(gpath, false).map_err(rt)?;
            let before = reg.guard(topic_id).cloned();
            if let Err(e) = reg.set_topic_enabled_until(topic_id, enable, until) {
                return Err(rt(topic_guard_refused(gpath, "toggle", topic_id, e)));
            }
            let after = reg.guard(topic_id).cloned().ok_or_else(|| rt("unknown topic".into()))?;
            // SECURITY: NIST AU-2 / AU-5 — the change is logged before it is saved; no log line, no change.
            adaptive_io_and_guards::audit_guard_change(gpath, "toggle", before.as_ref(), &after).map_err(rt)?;
            reg.save_atomic(gpath).map_err(rt)?;
            warn_topic_guards(&reg);
            print(&serde_json::json!({"topic_id": topic_id, "enabled": enable, "disabled_until_ms": until})).map_err(rt)
        }
        Some("eval") => {
            let gpath = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("topic-guard eval needs <guards.json> <query>"))?,
            );
            let query = args.get(3).ok_or_else(|| usage("topic-guard eval needs <query>"))?;
            let reg = adaptive_io_and_guards::TopicSafetyGuardRegistry::load_from_path(gpath, false).map_err(rt)?;
            warn_topic_guards(&reg);
            let hit = reg.evaluate_query(query);
            print(&serde_json::json!({"blocked": hit.is_some(), "matched_topic": hit})).map_err(rt)
        }
        Some("list") => {
            let gpath = Path::new(
                args.get(2)
                    .ok_or_else(|| usage("topic-guard list needs <guards.json>"))?,
            );
            let reg = adaptive_io_and_guards::TopicSafetyGuardRegistry::load_from_path(gpath, true).map_err(rt)?;
            warn_topic_guards(&reg);
            print(&reg.list_guards()).map_err(rt)
        }
        _ => Err(usage("topic-guard needs define, toggle, eval or list")),
    }
}

/// Prints the warnings of a guards file (`TopicSafetyGuardRegistry::warnings`) to stderr: after a change as well, so
/// that `toggle child-safety --enable` does not say "enabled" about a topic without words and nothing else.
fn warn_topic_guards(reg: &adaptive_io_and_guards::TopicSafetyGuardRegistry) {
    for w in reg.warnings() {
        eprintln!("nxdb: warning: {w}");
    }
}

/// Logs a refused `topic-guard` change (`adaptive_io_and_guards::audit_guard_refusal`) and gives back the text to
/// refuse with. The change stays refused when the log cannot be written; the text then says so (NIST AU-5).
fn topic_guard_refused(guard_file: &Path, action: &str, topic_id: &str, error: String) -> String {
    match adaptive_io_and_guards::audit_guard_refusal(guard_file, action, topic_id, &error) {
        Ok(()) => error,
        Err(log) => format!("{error} (and the attempt could not be logged: {log})"),
    }
}

/// NXDB-54: the picks of a notebook call (`--doc NAME`, `--topic TOPIC`, each may repeat).
fn notebook_sources(args: &[String]) -> notebook::Sources {
    notebook::Sources {
        documents: flags_all(args, "--doc").into_iter().map(str::to_string).collect(),
        topics: flags_all(args, "--topic").into_iter().map(str::to_string).collect(),
    }
}

/// NXDB-54 `nxdb notebook prompt|check|passage` (read-only; no network: the caller's model answers between
/// `prompt` and `check`).
///
/// Security: the answer file is untrusted model text, read with a 64 KiB cap (CWE-400) and attributed by
/// `notebook::finish` (citations from the system only, OWASP LLM09). `check` re-derives the shown passages from the
/// store (a caller cannot hand in its own passages) and, with `--expect`, refuses when they differ from what the
/// prompt showed (`sources_changed`). Errors are fixed codes (CWE-209).
fn run_notebook(args: &[String]) -> Result<(), (u8, String)> {
    let rt = |m: String| (1u8, m);
    let sub = args.get(1).map(String::as_str);
    let dir = args.get(2).ok_or((2u8, "notebook needs a store folder".to_string()))?;
    // The code stays first, for programs; the rest says what a person can do about it.
    let unreadable = |e: &str, what: &str| {
        rt(format!(
            "{e}: a file that may hold {what} is damaged or on another tier; check the files with `nxdb verify \
             {dir}/parts/FILE`, and see with `nxdb store tiers {dir} status` which ones are in an archive or on a warm \
             drive"
        ))
    };
    if sub == Some("passage") {
        let id = args
            .get(3)
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or((2u8, "notebook passage needs a document id".to_string()))?;
        let st = notebook::open_store(Path::new(dir)).map_err(rt)?;
        let p = notebook::passage(&st, id).map_err(|e| match &e[..] {
            "source_unreadable" => unreadable(&e, "this passage"),
            _ => rt(e),
        })?;
        return print(&serde_json::json!({"id": p.id, "topic": p.topic, "source": p.source,
            "partition_root": p.partition_root, "text": p.text}))
        .map_err(rt);
    }
    if !matches!(sub, Some("prompt" | "check")) {
        return Err((2, "notebook needs prompt, check or passage".into()));
    }
    let overview = args.iter().any(|a| a == "--overview");
    let model = flag(args, "--model").unwrap_or("");
    let answer_src = flag(args, "--answer-file");
    let question = if overview {
        None
    } else {
        let q = args.get(3).filter(|q| !q.starts_with("--")).ok_or((
            2u8,
            "notebook needs a question (or - for stdin, or --overview)".to_string(),
        ))?;
        if q == "-" && answer_src == Some("-") {
            return Err((2, "the question and the answer cannot both come from stdin".into()));
        }
        Some(if q == "-" {
            read_text_capped("-", notebook::MAX_QUESTION * 4).map_err(rt)?
        } else {
            q.clone()
        })
    };
    let st = notebook::open_store(Path::new(dir)).map_err(rt)?;
    let sources = notebook_sources(args);
    let prepared = match &question {
        Some(q) => notebook::prepare_ask(&st, &sources, q, model),
        None => notebook::prepare_overview(&st, &sources, model),
    }
    .map_err(|e| match e.as_str() {
        "source_unreadable" => unreadable(&e, "a part of the picked sources"),
        _ => rt(e),
    })?;
    if sub == Some("prompt") {
        let text = notebook::prompt(&prepared.question, &prepared.shown);
        let mut v = serde_json::json!({
            "format": "nxdb-notebook-prompt-v1",
            "question": prepared.question,
            // Nothing shown: answer "Not in the sources." without asking a model.
            "refused": prepared.shown.is_empty(),
            "shown": prepared.shown,
            "shown_digest": prepared.shown_digest,
            "prompt": text,
        });
        // As in the answer of `check`: only named when some file was left out.
        if prepared.partitions_unreadable > 0 {
            v["partitions_unreadable"] = prepared.partitions_unreadable.into();
        }
        return print(&v).map_err(rt);
    }
    let src = answer_src.ok_or((2u8, "notebook check needs --answer-file FILE (or -)".to_string()))?;
    if let Some(want) = flag(args, "--expect") {
        if want != prepared.shown_digest {
            return Err(rt("sources_changed".into()));
        }
    }
    let raw = read_text_capped(src, 64 * 1024).map_err(rt)?;
    let a = notebook::finish(prepared, &raw);
    let mut v = serde_json::to_value(&a).map_err(|_| rt("encode".into()))?;
    v["markdown"] = a.to_markdown().into();
    print(&v).map_err(rt)
}

/// Writes `bytes` to a NEW file (never overwrites; owner-only on Unix).
///
/// Security: create_new refuses an existing file or link (CWE-59, CWE-367); mode 0600 (CWE-732).
fn write_new_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .map_err(|_| format!("cannot create {path} (it must not exist)"))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|_| {
        // This call made the file, so its unfinished part goes again (CWE-459).
        let _ = std::fs::remove_file(path);
        format!("cannot write {path}")
    })
}

/// Parses `--mode` (allow-list) and `--k` (1..=50) of `roles pick|eval`.
fn roles_mode(args: &[String]) -> Result<roles::PickMode, (u8, String)> {
    let k = match num::<usize>(args, "--k").map_err(|e| (2u8, e))? {
        None => 5,
        Some(k) if (1..=roles::MAX_K).contains(&k) => k,
        Some(_) => return Err((2, "--k must be in 1..=50".into())),
    };
    match flag(args, "--mode").unwrap_or("search") {
        "search" => Ok(roles::PickMode::Search { k }),
        "tree" => Ok(roles::PickMode::Tree),
        _ => Err((2, "--mode must be search or tree".into())),
    }
}

/// NXDB-54 `nxdb roles import|pick|eval`.
///
/// Security: roster files are untrusted text, read with caps and never executed (roles.rs); requested tools are
/// reported, never granted (OWASP LLM06). `import` writes only a NEW store folder (built) or edits through the
/// store's teach protocol; `--out` is a new owner-only file. The eval file is capped at 64 MiB (CWE-400).
fn run_roles(args: &[String]) -> Result<(), (u8, String)> {
    let rt = |m: String| (1u8, m);
    match args.get(1).map(String::as_str) {
        Some("import") => {
            let from = args
                .get(2)
                .ok_or((2u8, "roles import needs a roster folder".to_string()))?;
            let dir = args
                .get(3)
                .ok_or((2u8, "roles import needs a store folder".to_string()))?;
            let upstream = flag(args, "--upstream").unwrap_or("");
            let roster = roles::import_dir(Path::new(from), upstream).map_err(rt)?;
            let d = Path::new(dir);
            let (taught, how) = if d.exists() {
                let mut es = store::EditStore::open_with(d, sliced::SlicedUse::OneShot).map_err(rt)?;
                (roles::teach_roster(&mut es, &roster).map_err(rt)?, "taught")
            } else {
                (roles::build_roster_store(&roster, d).map_err(rt)?, "built")
            };
            if let Some(out) = flag(args, "--out") {
                let bytes = serde_json::to_vec_pretty(&roster).map_err(|_| rt("encode".into()))?;
                write_new_private(out, &bytes).map_err(rt)?;
            }
            let flagged: Vec<_> = roster
                .profiles
                .iter()
                .filter(|p| !p.flags.is_empty())
                .map(|p| serde_json::json!({"slug": p.slug, "flags": p.flags}))
                .collect();
            print(&serde_json::json!({
                "kind": roster.kind,
                "upstream": roster.upstream,
                "store": how,
                "files_seen": roster.files_seen,
                "imported": roster.profiles.len(),
                "errors": roster.errors,
                "divisions": roster.divisions.iter().map(|(k, d)| (k.clone(), d.count))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                "taught": taught.taught,
                "unchanged": taught.unchanged,
                "teach_skipped": taught.skipped,
                "cut": taught.cut,
                "ms": taught.ms,
                "flagged": flagged,
                "tools_requested_by": roster.profiles.iter().filter(|p| !p.tools_requested.is_empty()).count(),
            }))
            .map_err(rt)?;
            let busy = taught.skipped.iter().any(|e| e.code == "store_busy");
            not_all(&[
                (
                    taught.skipped.len(),
                    if busy {
                        "roles were not taught because another program is editing the store (\"teach_skipped\"), try again"
                    } else {
                        "roles were refused by the store (\"teach_skipped\")"
                    },
                ),
                (roster.errors.len(), "files could not be used (\"errors\")"),
                (
                    taught.cut.len(),
                    "roles are longer than the store keeps, only their beginning counts (\"cut\")",
                ),
            ])
        }
        Some("pick") => {
            let dir = args
                .get(2)
                .ok_or((2u8, "roles pick needs a store folder".to_string()))?;
            let task = args.get(3).ok_or((2u8, "roles pick needs a task (or -)".to_string()))?;
            let task = if task == "-" {
                read_text_capped("-", roles::MAX_TASK_BYTES).map_err(rt)?
            } else {
                task.clone()
            };
            let mode = roles_mode(args)?;
            let st = roles::open_store(Path::new(dir)).map_err(rt)?;
            let (picks, division) = roles::pick_with(&st, &task, mode).map_err(rt)?;
            print(&serde_json::json!({"division": division, "picks": picks})).map_err(rt)
        }
        Some("eval") => {
            let dir = args
                .get(2)
                .ok_or((2u8, "roles eval needs a store folder".to_string()))?;
            let file = args.get(3).ok_or((2u8, "roles eval needs a tasks file".to_string()))?;
            let mode = roles_mode(args)?;
            let text = read_json_file(file).map_err(rt)?;
            let st = roles::open_store(Path::new(dir)).map_err(rt)?;
            #[derive(serde::Deserialize)]
            struct Row {
                task: String,
                division: String,
            }
            let (mut n, mut correct, mut in_list) = (0usize, 0usize, 0usize);
            let mut per: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
            let mut misses = Vec::new();
            for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
                let r: Row = serde_json::from_str(line).map_err(|_| rt(format!("line {} is not valid", i + 1)))?;
                let (picks, got) = roles::pick_with(&st, &r.task, mode).map_err(rt)?;
                n += 1;
                in_list += usize::from(picks.iter().any(|p| p.division == r.division));
                let e = per.entry(r.division.clone()).or_default();
                e.0 += 1;
                if got == r.division {
                    correct += 1;
                    e.1 += 1;
                } else {
                    misses.push(serde_json::json!({"line": i + 1, "expected": r.division, "got": got}));
                }
            }
            let rate = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
            print(&serde_json::json!({
                "n": n,
                "correct": correct,
                "accuracy": rate(correct),
                "in_suggestions": in_list,
                "in_suggestions_rate": rate(in_list),
                "per_division": per.into_iter().map(|(k, (t, c))| (k, serde_json::json!({"n": t, "correct": c})))
                    .collect::<serde_json::Map<_, _>>(),
                "misses": misses,
            }))
            .map_err(rt)
        }
        _ => Err((2, "roles needs import, pick or eval".into())),
    }
}

/// After a command that forgot something: says on stderr where the forgotten text may still be readable, and how to remove it there.
/// `left`: `EditReport::text_may_remain_in` (fixed words and allow-listed archive names).
///
/// Security: CWE-212. The program names these copies and gives the steps; it never touches a sealed archive itself,
/// because the file may hold the only copy of other partitions.
fn warn_text_remains(store: &Path, left: &[String]) {
    if left.is_empty() {
        return;
    }
    eprintln!(
        "nxdb: warning: the forgotten text may still be readable in: {}",
        left.join(", ")
    );
    for line in store::tiers::forget_advice(store, left) {
        eprintln!("  {line}");
    }
}

/// What to do when a skill from someone else is refused (`body skill import --peer`).
const SKILL_IRREVERSIBLE: &str = "irreversible_step: nothing was imported. A skill from someone else may not hold a \
    step that sends, pays, publishes, deletes or touches passwords. Do the task on this machine yourself (three times \
    or more), then make your own skill from it with nxdb body skill compile";

/// What to do about the vault's `no_key` (`body vault`, `mcp --vault-key-dir`).
const VAULT_NO_KEY: &str = "no_key: no vault key in the key folder (or credential); pass the folder that holds this \
    body's key. If that key is lost, remove the fields that `nxdb body vault list` shows with `nxdb body vault forget` \
    and store the values again";

/// What to do about the vault's `wrong_key`.
const VAULT_WRONG_KEY: &str = "wrong_key: the vault key in the key folder (or credential) opens none of this body's \
    fields; pass the folder that holds this body's key. If that key is lost, remove the fields that `nxdb body vault \
    list` shows with `nxdb body vault forget` and store the values again";

/// What to do about the vault's `bad_key`: a damaged key file, or one that Windows does not open for this account.
const VAULT_BAD_KEY: &str = "bad_key: the vault key file in the key folder (or credential) is damaged, is no regular \
    file, or was protected by Windows for another account or computer. Put it back from a copy, or run nxdb as the \
    account that made it. If that key is lost, remove the fields that `nxdb body vault list` shows with `nxdb body vault \
    forget` and store the values again with a key in a new folder";

/// What to do about a vault key that other accounts can use. Not the text for signing keys: a vault key has no readers
/// who could revoke it, and a new key does not open the old fields.
const VAULT_KEY_NOT_PRIVATE: &str =
    "key_not_private: other accounts can read or change the vault key file, or another \
    account owns it, so it was not used. If another account owns it, run nxdb as that account. If it is yours, run \
    `chmod 600` on it (on a disk without Unix file modes, move the key folder to one that has them), so that the vault \
    opens again. If someone may have read the key, then change the stored secrets where they are used, `body vault \
    forget` every field, and store the new values with a key in a new folder";

/// The text for a vault key error `e`: the library's codes stay stable for MCP and tests, a person needs the next step.
fn vault_key_error(e: String) -> String {
    match e.as_str() {
        "no_key" => VAULT_NO_KEY.into(),
        "wrong_key" => VAULT_WRONG_KEY.into(),
        "bad_key" => VAULT_BAD_KEY.into(),
        "key_not_private" => VAULT_KEY_NOT_PRIVATE.into(),
        _ => e,
    }
}

/// The text for a folder of the command line that is missing or no folder. `option`: which option named it, with a space
/// behind it, or empty.
fn no_folder(option: &str, dir: &str) -> String {
    format!("{option}{dir}: there is no such folder, or it cannot be read")
}

/// Says in plain words what `not_a_code_index` means for the file named with `--index` or `--code-index`; every other
/// code is passed on as it is.
fn code_index_error(e: String, file: Option<&str>) -> String {
    match (e.as_str(), file) {
        ("not_a_code_index", Some(f)) => format!(
            "{f}, or {f}.log, {f}.delta or {f}.next, is there already and is no code index, so nothing was written. Make \
             an index in a new file with `nxdb code index <root> --index FILE`; if this one is a damaged index, delete it \
             yourself first"
        ),
        _ => e,
    }
}

/// Warns on stderr when every account on this machine can read or change the TLS private key file. Only a warning:
/// the file is the operator's own, often managed by a certificate client, and a server that suddenly refuses to
/// start would be the worse surprise.
///
/// Security: CWE-732 (key file permissions), NIST SC-12. Unix only; the key itself is never printed (CWE-532).
fn warn_open_tls_key(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Links are followed on purpose: certificate clients publish keys through links.
        if std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o007 != 0) {
            eprintln!(
                "nxdb: warning: every account on this machine can use the TLS key {}; run chmod 600 on it (or 640 with \
                 the group of the server)",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            // The library answers with the bare code (stable for MCP and tests); a person needs the next step.
            let msg = if msg == "key_not_private" {
                sign::KEY_NOT_PRIVATE_HELP.to_string()
            } else {
                // A command that finds a mistake later than cli_options.rs does adds the whole help text (over 200 lines,
                // the message far above them). Shown are the lines of that command, as for a mistyped option.
                match msg.strip_suffix(USAGE).zip(cli_options::command_like(&args)) {
                    Some((text, command)) => format!("{text}{}", cli_options::help_lines(USAGE, &command)),
                    None => msg,
                }
            };
            // SECURITY: one-line message, no internals (CWE-209).
            eprintln!("nxdb: {msg}");
            ExitCode::from(code)
        }
    }
}
/// `nxdb branch init|list|create|delete|commit|snapshot|diff|merge|apply|log|verify REPO ...` (UNXDB-1): persistent
/// Git-for-Knowledge branches over document catalogs (src/knowledge_branch.rs). Prints JSON.
///
/// Security: names, keys and ids are allow-listed by the library before they touch a path (CWE-22); `--put` files
/// are hashed as a stream (no size-check-then-read, CWE-367) and their contents are never printed; a store snapshot
/// reads only verified partitions.
fn branch_cmd(args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::knowledge_branch::{self as kb, Repo, Strategy};
    use std::collections::{BTreeMap, BTreeSet};
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    let sub = args.get(1).map(String::as_str);
    let repo = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage("branch needs a subcommand and a repository folder"))?;
    let arg = |i: usize, what: &str| args.get(i).map(String::as_str).ok_or_else(|| usage(what));
    let msg = flag(args, "-m").unwrap_or("");
    // Streams a file through SHA-256 (any size; nothing kept in memory).
    let hash_file = |p: &str| -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let mut f = std::fs::File::open(p).map_err(|_| format!("cannot read {p}"))?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).map_err(|_| format!("cannot read {p}"))?;
        Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
    };
    match sub {
        Some("init") => {
            let r = Repo::init(repo).map_err(rt)?;
            print(&serde_json::json!({"main": r.head("main").map_err(rt)?})).map_err(rt)
        }
        Some("list") => {
            let r = Repo::open(repo).map_err(rt)?;
            let mut out = BTreeMap::new();
            for b in r.branches().map_err(rt)? {
                let h = r.head(&b).map_err(rt)?;
                out.insert(b, h);
            }
            print(&out).map_err(rt)
        }
        Some("create") => {
            let name = arg(3, "branch create needs REPO NAME [--from BRANCH]")?;
            let r = Repo::open(repo).map_err(rt)?;
            let at = r
                .create_branch(name, flag(args, "--from").unwrap_or("main"))
                .map_err(rt)?;
            print(&serde_json::json!({"branch": name, "head": at})).map_err(rt)
        }
        Some("delete") => {
            let name = arg(3, "branch delete needs REPO NAME")?;
            Repo::open(repo).map_err(rt)?.delete_branch(name).map_err(rt)?;
            print(&serde_json::json!({"deleted": name})).map_err(rt)
        }
        Some("commit") => {
            // `--put KEY FILE` (repeatable): the document's digest is the SHA-256 of FILE; `--delete KEY` (repeatable).
            let name = arg(3, "branch commit needs REPO BRANCH --put KEY FILE | --delete KEY")?;
            let mut puts = BTreeMap::new();
            let mut i = 4;
            while i < args.len() {
                if args[i] == "--put" {
                    let (k, f) = match (args.get(i + 1), args.get(i + 2)) {
                        (Some(k), Some(f)) => (k, f),
                        _ => return Err(usage("--put needs KEY FILE")),
                    };
                    puts.insert(k.clone(), hash_file(f).map_err(rt)?);
                    i += 3;
                } else {
                    i += 1;
                }
            }
            let dels: BTreeSet<String> = flags_all(args, "--delete").into_iter().map(String::from).collect();
            let r = Repo::open(repo).map_err(rt)?;
            let id = r.commit_changes(name, &puts, &dels, msg).map_err(rt)?;
            print(&serde_json::json!({"branch": name, "head": id})).map_err(rt)
        }
        Some("snapshot") => {
            // The whole catalog of a routed store becomes one commit on BRANCH ("<topic>#<id>" -> text digest).
            let name = arg(3, "branch snapshot needs REPO BRANCH STORE")?;
            let sdir = arg(4, "branch snapshot needs REPO BRANCH STORE")?;
            let st = store::Store::open_with(
                Path::new(sdir),
                store::DEFAULT_SKETCH_RAM_MB,
                sliced::SlicedUse::OneShot,
            )
            .map_err(rt)?;
            let docs = st.doc_digests(kb::MAX_DOCS).map_err(rt)?;
            let n = docs.len();
            let r = Repo::open(repo).map_err(rt)?;
            let m = if msg.is_empty() { "store snapshot" } else { msg };
            let id = r.commit_catalog(name, docs, m).map_err(rt)?;
            print(&serde_json::json!({"branch": name, "head": id, "documents": n})).map_err(rt)
        }
        Some("diff") => {
            let a = arg(3, "branch diff needs REPO BASE HEAD")?;
            let b = arg(4, "branch diff needs REPO BASE HEAD")?;
            print(&Repo::open(repo).map_err(rt)?.diff(a, b).map_err(rt)?).map_err(rt)
        }
        Some("merge") => {
            let src = arg(3, "branch merge needs REPO FROM INTO [--strategy fail|ours|theirs]")?;
            let dst = arg(4, "branch merge needs REPO FROM INTO [--strategy fail|ours|theirs]")?;
            let strategy = match flag(args, "--strategy") {
                None | Some("fail") => Strategy::Fail,
                Some("ours") => Strategy::Ours,
                Some("theirs") => Strategy::Theirs,
                Some(_) => return Err(usage("--strategy must be fail, ours or theirs")),
            };
            let rep = Repo::open(repo)
                .map_err(rt)?
                .merge(src, dst, strategy, msg)
                .map_err(rt)?;
            print(&rep).map_err(rt)?;
            if rep.outcome == "conflicts" {
                // Exit 1: the merge was refused; nothing was written.
                return Err((
                    1,
                    format!(
                        "{} conflicting keys; nothing merged. Keep one side with --strategy ours or --strategy theirs. Two \
                         new documents with the same number conflict as well: to keep both, forget one in its store, teach \
                         it again with another --id, take a new snapshot and merge again",
                        rep.conflicts.len()
                    ),
                ));
            }
            Ok(())
        }
        Some("log") => {
            let rev = arg(3, "branch log needs REPO BRANCH|COMMIT [--limit N]")?;
            let limit = num::<usize>(args, "--limit").map_err(|e| usage(&e))?.unwrap_or(20);
            print(&Repo::open(repo).map_err(rt)?.log(rev, limit).map_err(rt)?).map_err(rt)
        }
        Some("verify") => print(&Repo::open(repo).map_err(rt)?.verify().map_err(rt)?).map_err(rt),
        Some("apply") => {
            // The store becomes exactly the catalog of BRANCH|COMMIT (branch_apply.rs): texts it lacks come from the
            // `--from` stores, found by digest; refused before any write if one is missing.
            let rev = arg(
                3,
                "branch apply needs REPO BRANCH|COMMIT STORE [--from STORE ...] [--dry-run]",
            )?;
            let sdir = arg(
                4,
                "branch apply needs REPO BRANCH|COMMIT STORE [--from STORE ...] [--dry-run]",
            )?;
            let froms: Vec<&Path> = args
                .windows(2)
                .filter(|w| w[0] == "--from")
                .map(|w| Path::new(w[1].as_str()))
                .collect();
            // SECURITY: a bounded number of source stores (CWE-400).
            if froms.len() > 16 {
                return Err(usage("at most 16 --from stores"));
            }
            let r = Repo::open(repo).map_err(rt)?;
            let docs = r.commit(&r.resolve(rev).map_err(rt)?).map_err(rt)?.docs;
            let dry = args.iter().any(|a| a == "--dry-run");
            let rep = nxdb::branch_apply::apply_catalog(Path::new(sdir), &docs, &froms, dry).map_err(rt)?;
            print(&rep).map_err(rt)?;
            warn_text_remains(Path::new(sdir), &rep.text_may_remain_in);
            if !dry && !rep.matches {
                return Err((
                    1,
                    "the store does not match the catalog after the apply; run it again".into(),
                ));
            }
            Ok(())
        }
        _ => Err(usage(
            "branch needs init, list, create, delete, commit, snapshot, diff, merge, apply, log or verify",
        )),
    }
}
/// NXDB-55: `nxdb lessons <sub> <store-dir> ...`, the experience memory of one store (see docs/commands/nxdb-lessons.md).
///
/// Security: tool names, error and fix text are untrusted; `nxdb::lessons` length-caps them, scrubs secrets before
/// storage (CWE-532) and checks labels against allow-lists (CWE-20). Errors are fixed codes (CWE-209).
///
/// A missing argument ends with exit code 2 and the help, like in every other command; what the store refuses ends with 1.
fn lessons_cli(sub: &str, args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::lessons::{LessonLimits, Lessons};
    let usage = |m: String| (2u8, format!("{m}\n{USAGE}"));
    let dir = args
        .get(2)
        .map(Path::new)
        .ok_or_else(|| usage(format!("lessons {sub}: missing <store-dir>")))?;
    let pos = |i: usize, what: &str| {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| usage(format!("lessons {sub}: missing {what}")))
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let lim = LessonLimits::default();
    let mut l = Lessons::open(dir).map_err(|e| match e.0 {
        "not_a_store" => (1u8, store::NO_STORE.to_string()),
        c => (1u8, c.to_string()),
    })?;
    // Fixed codes only; the one a person can fix alone also says how (PC run 2026-12-20, NXDB-PC-18 finding b).
    let e = |x: nxdb::lessons::LessonError| {
        let text = match x.0 {
            "store_needs_two_topics" => {
                "store_needs_two_topics: the store has one topic, so it cannot route and nothing can be taught to it; build \
                 a new store from a corpus with two or more topics"
            }
            "store_part_away" => {
                "store_part_away: a part of the store that this step needs is in an archive or on a warm drive that is not \
                 connected, so the step was not done; `nxdb store tiers <store> status` shows where it is. For a warm drive, \
                 connect it and try again. An archive that is detached needs `nxdb store tiers <store> attach FILE \
                 --wear-ledger FILE` first; `nxdb store tiers <store> move --to hot --part NAME --wear-ledger FILE` (or \
                 --all) then brings the part back"
            }
            "store" => {
                "store: the store did not take this step (a damaged file, or a disk that is full or read-only)"
            }
            c => c,
        };
        (1u8, text.to_string())
    };
    let out = match sub {
        "record-failure" => {
            let (tool, error) = (pos(3, "<tool>")?, pos(4, "<error>")?);
            let context = flag(args, "--context").unwrap_or("");
            let out = l.lesson_record_failure(tool, error, context, now, &lim).map_err(e)?;
            // Exit code 0 all the same: the failure is recorded, and a caller that tries again would count it twice.
            if let Some(code) = out.summary_not_updated {
                eprintln!(
                    "nxdb: warning: the failure is recorded; do not record it again. But the text about this lesson in the \
                     store could not be brought up to date ({code}). Until the next `record-failure` or `verify` of this \
                     lesson, questions to the store may get the old text, which does not say that the fix failed.{}",
                    // Not the general text of the code: that one says "try again", which would count the failure twice.
                    if code == "store_part_away" {
                        " The part of the store with that text is in an archive or on a warm drive that is not connected: \
                         `nxdb store tiers <store> status` shows where it is, and `nxdb store tiers <store> move --to hot \
                         --part NAME --wear-ledger FILE` (or --all) brings it back"
                    } else {
                        ""
                    }
                );
            }
            serde_json::to_value(out)
        }
        "record-fix" => serde_json::to_value(
            l.lesson_record_fix(
                pos(3, "<signature>")?,
                pos(4, "<fix>")?,
                flag(args, "--source").unwrap_or("person"),
                now,
            )
            .map_err(e)?,
        ),
        "verify" => serde_json::to_value(l.lesson_verify(pos(3, "<signature>")?, now).map_err(e)?),
        "lookup" => serde_json::to_value(l.lesson_lookup(pos(3, "<tool>")?, pos(4, "<error>")?).map_err(e)?),
        "similar" => serde_json::to_value(l.lessons_similar(pos(3, "<tool>")?, pos(4, "<error>")?, 5).map_err(e)?),
        "fixes" => serde_json::to_value(l.lesson_fixes(pos(3, "<signature>")?).map_err(e)?),
        "list" => serde_json::to_value(
            l.lessons_list(flag(args, "--tool"), flag(args, "--status"), 200)
                .map_err(e)?,
        ),
        "stats" => serde_json::to_value(l.lessons_stats()),
        "digest" => serde_json::to_value(l.lessons_digest(now - 7 * 86_400, 20)),
        "compact" => serde_json::to_value(l.lessons_compact(now, &lim).map_err(e)?),
        "delete" => {
            l.lesson_delete(pos(3, "<signature>")?).map_err(e)?;
            // The lesson's taught summary may still be in a sealed archive: said as after `store forget` (CWE-212).
            warn_text_remains(dir, &l.text_may_remain_in());
            Ok(serde_json::json!({"deleted": true}))
        }
        "merge-families" => serde_json::to_value(l.lessons_merge_families(now).map_err(e)?),
        "fold" => {
            l.fold_now().map_err(e)?;
            Ok(serde_json::json!({"folded": true}))
        }
        "import-history" => serde_json::to_value(
            l.lessons_import_history(Path::new(pos(3, "<runs-dir>")?), &lim)
                .map_err(e)?,
        ),
        _ => return Err(usage("lessons: unknown subcommand".into())),
    }
    .map_err(|_| (1u8, "lessons: cannot encode the answer".to_string()))?;
    print(&out).map_err(|m| (1u8, m))
}

/// NXDB-56: `nxdb store tiers <store-dir> <init|claim|policy|status|plan|apply|move|detach|attach|deleted|verify> ...`
/// (docs/commands/nxdb-store-tiers.md).
///
/// Security: tier folders and archive files come from the operator; `store::tiers` checks names against
/// allow-lists, refuses links (CWE-22, CWE-59), verifies every byte before use (NIST SI-7) and charges every move to
/// the wear ledger, which `apply` and `move` require unless `--dry-run` (NIST SC-5).
fn store_tiers_cli(args: &[String]) -> Result<(), (u8, String)> {
    use store::tiers;
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    let d = Path::new(args.get(2).ok_or_else(|| usage("store tiers needs a store folder"))?);
    // Said before anything is looked for in it: a folder that is no store has no tiers either, but "run init" would be
    // the wrong advice.
    if !d.join("router.nxdbp").is_file() {
        return Err(rt(store::NO_STORE.into()));
    }
    let policy = |base: tiers::Policy| -> Result<tiers::Policy, (u8, String)> {
        let get = |n: &str, v: u64| -> Result<u64, (u8, String)> {
            Ok(num::<u64>(args, n).map_err(|e| usage(&e))?.unwrap_or(v))
        };
        Ok(tiers::Policy {
            warm_after: get("--warm-after", base.warm_after)?,
            archive_after: get("--archive-after", base.archive_after)?,
            promote_uses: get("--promote-uses", base.promote_uses)?,
            hot_max_bytes: get("--hot-max-bytes", base.hot_max_bytes)?,
        })
    };
    let opts = || -> Result<tiers::MoveOptions, (u8, String)> {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let ledger = flag(args, "--wear-ledger").map(std::path::PathBuf::from);
        // SECURITY: real moves are always charged to a wear budget (NIST SC-5).
        if !dry_run && ledger.is_none() {
            return Err(usage("store tiers apply/move need --wear-ledger FILE (or --dry-run)"));
        }
        Ok(tiers::MoveOptions {
            ledger,
            dry_run,
            remove_unlisted: args.iter().any(|a| a == "--remove-unlisted"),
        })
    };
    // SECURITY: a damaged file in `parts/` that has another copy left is an error of the store, not of the move: the command
    // must not end as if all were well (CWE-754, NIST SI-7).
    let kept =
        |rep: &tiers::ApplyReport| match rep.kept_copies.len() {
            0 => Ok(()),
            n => Err(rt(format!(
            "{} in parts/, so the copy in the warm folder was kept (see \"kept_copies\" above): check both files with \
             `nxdb verify FILE` and put a good one in parts/",
            if n == 1 { "1 partition is damaged".into() } else { format!("{n} partitions are damaged") }
        ))),
        };
    match args.get(3).map(String::as_str) {
        Some("init") => {
            let w = flag(args, "--warm").ok_or_else(|| usage("store tiers init needs --warm DIR"))?;
            let a = flag(args, "--archive").ok_or_else(|| usage("store tiers init needs --archive DIR"))?;
            print(&tiers::init(d, Path::new(w), Path::new(a), policy(tiers::Policy::default())?).map_err(rt)?)
                .map_err(rt)
        }
        Some("policy") => {
            let cur = tiers::TierState::load(d)
                .map_err(rt)?
                .ok_or_else(|| rt(tiers::NO_TIERS.into()))?;
            print(&tiers::set_policy(d, policy(cur.policy.clone())?).map_err(rt)?).map_err(rt)
        }
        Some("status") => print(&tiers::status(d).map_err(rt)?).map_err(rt),
        Some("plan") => print(&tiers::plan(d).map_err(rt)?).map_err(rt),
        Some("apply") => {
            let o = opts()?;
            let rep = tiers::apply(d, &o).map_err(rt)?;
            print(&rep).map_err(rt)?;
            // A refused move (the budget of the day, a folder that is not connected) is tried again by the next apply, but
            // a scheduled job has to notice that work is left (CWE-754). A dry run refuses nothing.
            match rep.refused {
                0 => kept(&rep),
                n => Err(rt(format!(
                    "{n} of {} moves were refused (see \"refused\" above); the next apply tries them again",
                    rep.moves.len()
                ))),
            }
        }
        Some("move") => {
            let to = flag(args, "--to")
                .and_then(tiers::Tier::parse)
                .ok_or_else(|| usage("--to hot|warm|archive"))?;
            let all = args.iter().any(|a| a == "--all");
            let files: Vec<String> = flags_all(args, "--part").into_iter().map(str::to_string).collect();
            if !all && files.is_empty() {
                return Err(usage("store tiers move needs --part FILE ... or --all"));
            }
            let rep = tiers::move_parts(d, &files, all, to, &opts()?).map_err(rt)?;
            print(&rep).map_err(rt)?;
            // The person named these partitions, so a move that did not happen is a failure of the command: a script
            // that goes on to delete an archive must stop here (CWE-754). `apply` tries again another day.
            if rep.refused > 0 {
                return Err(rt(format!(
                    "{} of {} moves were refused (see \"refused\" above)",
                    rep.refused,
                    rep.moves.len()
                )));
            }
            kept(&rep)
        }
        Some("claim") => print(&tiers::claim(d).map_err(rt)?).map_err(rt),
        Some("detach") => {
            let a = args
                .get(4)
                .ok_or_else(|| usage("store tiers detach needs <archive-file-name> --to DIR"))?;
            let to = flag(args, "--to").ok_or_else(|| usage("store tiers detach needs --to DIR"))?;
            let rep = tiers::detach(d, a, Path::new(to)).map_err(rt)?;
            print(&rep).map_err(rt)?;
            if rep.only_here > 0 {
                eprintln!(
                    "nxdb: warning: {} partitions exist only in {a}: keep the file; the store cannot read them until it is \
                     attached again",
                    rep.only_here
                );
            }
            Ok(())
        }
        Some("deleted") => {
            let a = args
                .get(4)
                .ok_or_else(|| usage("store tiers deleted needs <archive-file-name>"))?;
            print(&tiers::deleted(d, a).map_err(rt)?).map_err(rt)
        }
        Some("attach") => {
            let f = args
                .get(4)
                .ok_or_else(|| usage("store tiers attach needs <archive-file>"))?;
            print(&tiers::attach(d, Path::new(f), flag(args, "--wear-ledger").map(Path::new)).map_err(rt)?).map_err(rt)
        }
        Some("verify") => {
            // SECURITY: like the other verify commands: a check that found an error ends with exit code 1, so a script
            // cannot take it for a good one (CWE-754, NIST SI-7).
            let rep = tiers::verify(d).map_err(rt)?;
            print(&rep).map_err(rt)?;
            if rep.ok {
                Ok(())
            } else {
                Err(rt(format!(
                    "{} problems were found (see \"errors\" above)",
                    rep.errors.len()
                )))
            }
        }
        _ => Err(usage(
            "store tiers needs init, claim, policy, status, plan, apply, move, detach, attach, deleted or verify",
        )),
    }
}

/// NXDB-57: `nxdb snapshot <create|verify|serve|pull|query|bench> ...` (docs/commands/nxdb-snapshot.md): share a
/// store read-only as a checked snapshot; remote readers fetch only routed partitions by byte range.
///
/// Security: deny by default: `pull` and `query` need `--trust HEX` (Ed25519 key) or `--pin-root HEX`; the HTTP
/// source and server are loopback only (CWE-918, CWE-319; a TLS tunnel carries it further); `serve --public` needs a
/// users file (signed-in identity); tokens come from `NXDB_SNAPSHOT_TOKEN`, never argv (CWE-214).
fn snapshot_cli(args: &[String]) -> Result<(), (u8, String)> {
    use nxdb::{snapshot, snapshot_bench, snapshot_server};
    use std::sync::Arc;
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    let pos = |i: usize, what: &str| -> Result<&str, (u8, String)> {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| usage(&format!("snapshot: missing {what}")))
    };
    // Trust options of `pull` and `query`.
    let trust = || -> Result<snapshot::Trust, (u8, String)> {
        if let Some(r) = flag(args, "--pin-root") {
            // SECURITY: only one of the two can be checked here, so asking for both is refused, not half done (CWE-347).
            if args.iter().any(|a| a == "--trust") {
                return Err(usage("snapshot pull/query take --trust or --pin-root, not both"));
            }
            return Ok(snapshot::Trust::Pin(r.to_string()));
        }
        let keys = sign::parse_trusted(flags_all(args, "--trust")).map_err(|e| usage(&e.to_string()))?;
        if keys.is_empty() {
            return Err(usage(
                "snapshot pull/query need --trust HEX or --pin-root HEX (deny by default)",
            ));
        }
        Ok(snapshot::Trust::Keys(keys))
    };
    // SECURITY: a token is read from the environment so it does not show in the process list (CWE-214).
    let token = || std::env::var("NXDB_SNAPSHOT_TOKEN").ok().filter(|t| !t.is_empty());
    let source = |what: &str| -> Result<Arc<dyn snapshot::RangeSource>, (u8, String)> {
        if what.starts_with("http://") {
            let src = snapshot::HttpSource::new(what, token()).map_err(rt)?;
            // A minute without a word looks like a program that hangs, so each wait is told (stderr, so the JSON on
            // stdout stays alone).
            Ok(Arc::new(src.tell_waits(|w| {
                use std::io::Write;
                // `writeln!` and not `eprintln!`: a closed stderr must not end the program (CWE-248).
                let _ = writeln!(
                    std::io::stderr(),
                    "nxdb: the server is busy; asking again in {:.1} s",
                    w.as_secs_f64()
                );
            })))
        } else {
            Ok(Arc::new(snapshot::DirSource::new(Path::new(what))))
        }
    };
    match args.get(1).map(String::as_str) {
        Some("create") => {
            let st = pos(2, "<store-dir>")?;
            let out = pos(3, "<new-snapshot-dir>")?;
            let label = flag(args, "--label").unwrap_or("snapshot");
            let r = snapshot::create(
                Path::new(st),
                Path::new(out),
                label,
                flag(args, "--key-dir").map(Path::new),
            );
            print(&r.map_err(rt)?).map_err(rt)
        }
        Some("verify") => {
            let d = pos(2, "<snapshot-dir>")?;
            let keys = sign::parse_trusted(flags_all(args, "--trust")).map_err(|e| usage(&e.to_string()))?;
            let pin = flag(args, "--pin-root");
            if pin.is_some_and(|p| sign::unhex::<32>(p).is_none()) {
                return Err(usage(
                    "--pin-root needs the snapshot_root its maker gave you (64 lowercase hex characters)",
                ));
            }
            let mut r =
                snapshot::verify_dir(Path::new(d), (!keys.is_empty()).then_some(keys.as_slice())).map_err(rt)?;
            if let Some(want) = pin {
                // SECURITY: the root binds every listed name, size, hash and partition root, so a root that came from
                // the maker another way proves the same as a signature (CWE-345).
                if r.snapshot_root != want {
                    return Err(rt("the snapshot's root is not the pinned root; refused".into()));
                }
                r.not_checked.clear();
            }
            let ok = r.ok;
            print(&r).map_err(rt)?;
            if ok {
                Ok(())
            } else {
                Err(rt("the snapshot does not verify".into()))
            }
        }
        Some("serve") => {
            let d = pos(2, "<snapshot-dir>")?;
            let mut cfg = snapshot_server::ServeCfg::default();
            if let Some(a) = flag(args, "--bind") {
                cfg.bind = a.parse().map_err(|_| usage("--bind needs IP:PORT"))?;
            }
            let lim = |n: &str, d: usize| -> Result<usize, (u8, String)> {
                match num::<usize>(args, n).map_err(|e| usage(&e))? {
                    None => Ok(d),
                    Some(v) if (1..=100_000).contains(&v) => Ok(v),
                    Some(_) => Err(usage(&format!("{n} must be in 1..=100000"))),
                }
            };
            cfg.max_conns = lim("--max-conns", cfg.max_conns)?;
            cfg.max_conns_per_ip = lim("--max-conns-per-ip", cfg.max_conns_per_ip)?;
            cfg.max_inflight_per_user = lim("--max-inflight-per-user", cfg.max_inflight_per_user)?;
            cfg.per_ip_per_min = lim("--per-ip-per-min", cfg.per_ip_per_min as usize)? as u32;
            cfg.per_user_per_min = lim("--per-user-per-min", cfg.per_user_per_min as usize)? as u32;
            cfg.rate_limit = !args.iter().any(|a| a == "--no-rate-limit");
            cfg.public = args.iter().any(|a| a == "--public");
            cfg.client_ip_header = flag(args, "--client-ip-header").map(|h| h.to_ascii_lowercase());
            if let Some(u) = flag(args, "--users") {
                cfg.users = Some(snapshot_server::read_users(Path::new(u)).map_err(rt)?);
            }
            let (running, rep) = snapshot_server::start(Path::new(d), cfg).map_err(rt)?;
            print(&rep).map_err(rt)?;
            running.wait();
            Ok(())
        }
        Some("new-token") => {
            let (tok, hash) = snapshot_server::new_token().map_err(rt)?;
            // The token is shown once for the operator to hand over; only its hash goes in the users file.
            print(&serde_json::json!({"token": tok, "users_file_line": format!("NAME {hash}")})).map_err(rt)
        }
        Some("pull") => {
            let src = source(pos(2, "<url-or-dir>")?)?;
            let out = pos(3, "<new-dir>")?;
            print(&snapshot::pull(src.as_ref(), Path::new(out), &trust()?).map_err(rt)?).map_err(rt)
        }
        Some("query") => {
            let src = source(pos(2, "<url-or-dir>")?)?;
            let cache = pos(3, "<cache-dir>")?;
            let q = pos(4, "<question>")?;
            if q.len() > 64 * 1024 {
                return Err(usage("question longer than 64 KiB"));
            }
            let (st, mirror, rep) = snapshot::open_remote(src, Path::new(cache), &trust()?, false).map_err(rt)?;
            let r = st.query(q, 64, 20, 10, false);
            print(&serde_json::json!({"open": rep, "query": r, "fetched": mirror.stats()})).map_err(rt)
        }
        Some("bench") => {
            let snap = pos(2, "<snapshot-dir>")?;
            let qs = pos(3, "<questions.jsonl>")?;
            let work = flag(args, "--work").ok_or_else(|| usage("snapshot bench needs --work NEW-DIR"))?;
            let n = num::<usize>(args, "--n")
                .map_err(|e| usage(&e))?
                .unwrap_or(200)
                .clamp(1, 100_000);
            print(&snapshot_bench::bench(Path::new(snap), Path::new(qs), n, Path::new(work)).map_err(rt)?).map_err(rt)
        }
        _ => Err(usage(
            "snapshot needs create, verify, serve, new-token, pull, query or bench",
        )),
    }
}

// crates/nxdb/src/cli_options.rs: which options and how many other words each command of the `nxdb` program takes.
//
// Purpose: one table for the whole program, checked before a command starts. Commands look their options up by name
//          and never see a word they do not look for. Before 2026-12-22 a mistyped option was therefore skipped
//          without a word: `--enforce-waer`, `--tenant` for `--tenants`, `--addr` for `--bind`. The command ran without the
//          limit or address the person had asked for.
// Inputs:  the words of the command line (typed by a person or passed by a script; not trusted to be right) and the
//          help text of the program.
// Outputs: nothing when the line is understood; otherwise one sentence for the person. Nothing is read or written.
// Security: fail closed (CWE-636, CWE-754; NIST SI-10): an unknown option, an option without its value, a second
//          option of a kind of which only the first would count, or a word too many stops the command. Words from the
//          line are shown shortened and without control characters (CWE-117, CWE-150).
// Dependencies: std only.

/// One command: the words that name it, how many other words it takes before its options (at least, at most), and its
/// options.
///
/// In the name `_` stands for a word of the person's own (`store tiers STORE move`). An option is written as
/// - `--full`: a switch;
/// - `--bind=`: takes one value, once; the value may not be blank;
/// - `--label~`: takes one text, once; the text may be blank (a script may pass an empty title);
/// - `--trust=*`: takes one value and may be given again;
/// - `--put=2*`: takes two words and may be given again.
struct Command {
    name: &'static str,
    words: (usize, usize),
    options: &'static str,
}

/// For commands that take as many words as fit on the line.
const MANY: usize = usize::MAX;

/// Short form for the table.
const fn c(name: &'static str, least: usize, most: usize, options: &'static str) -> Command {
    Command {
        name,
        words: (least, most),
        options,
    }
}

/// Every command of the program. `tests/cli_options.rs` holds it against the help text in both directions.
const COMMANDS: &[Command] = &[
    c("detect", 1, 1, ""),
    c("probe", 1, 1, "--max-mb= --max-reads= --max-secs="),
    c(
        "probe-write",
        1,
        1,
        "--max-mib= --appends= --max-secs= --wear-ledger= --enforce-wear",
    ),
    c("wear status", 2, 2, ""),
    c("wear set", 2, 2, "--endurance-tb= --over-years= --share-pct="),
    c("plan", 1, 1, ""),
    c(
        "bound",
        0,
        0,
        "--model= --machine= --bpp= --hit= --tokens= --tokens-per-pass=",
    ),
    c("guards check", 1, 1, ""),
    c("guards eval", 2, 2, "--verdict="),
    // Partitions, signatures and model files.
    c("pack", 1, 1, "--seg=3* --chunk-kb= --wear-ledger= --enforce-wear"),
    c("ls", 1, 1, "--chunks"),
    c(
        "verify",
        1,
        1,
        "--sig= --trust=* --trust-file= --revoke=* --revoke-file= --rotation=*",
    ),
    c("key rotate", 1, 1, "--out="),
    c("key", 1, 1, ""),
    c("sign", 1, 1, "--key-dir= --label~ --out="),
    c("cat", 2, 2, "--offset= --len= --out="),
    c("gguf info", 1, 1, "--tensors"),
    c("gguf import", 2, 2, "--chunk-kb= --wear-ledger= --enforce-wear"),
    c("gguf export", 2, 2, "--wear-ledger= --enforce-wear"),
    c("convert detect", 1, 1, ""),
    c("convert import", 2, 2, "--wear-ledger= --enforce-wear"),
    c("convert export", 2, 2, "--wear-ledger= --enforce-wear"),
    c("convert tensor", 2, 2, ""),
    c("share add", 3, 3, ""),
    c("share list", 1, 1, ""),
    c("share export", 3, 3, ""),
    c("share remove", 2, 2, ""),
    c(
        "lineage merge",
        1,
        1,
        "--source=* --weight=* --soft-metadata --recipe-only --max-parameters= --max-storage-bytes= --min-free-bytes=",
    ),
    c(
        "lineage materialize",
        2,
        2,
        "--source=* --max-parameters= --max-storage-bytes= --min-free-bytes=",
    ),
    c(
        "lineage grow",
        1,
        1,
        "--source=* --seg=* --max-parameters= --max-storage-bytes= --min-free-bytes=",
    ),
    c("lineage export", 2, 2, "--source=*"),
    c("lineage show", 1, 1, "--source=*"),
    c("lineage evidence", 1, 1, "--file= --subject="),
    c("lineage kinship", 2, 2, ""),
    c("model import", 2, 2, "--wear-ledger= --enforce-wear"),
    c("model export", 2, 2, "--wear-ledger= --enforce-wear"),
    c("model verify", 1, 1, ""),
    c("model show", 1, 1, "--tensors --metadata"),
    c("model row", 3, MANY, ""),
    c("model vocab", 1, 1, ""),
    c("model template", 1, 1, ""),
    c("nxm pack", 3, MANY, ""),
    c("nxm verify", 1, 1, ""),
    c("nxm unpack", 3, 3, ""),
    // Questions to a store and their measurement.
    c("decide-eval", 1, 1, ""),
    c("escalate fit", 1, 1, "--model= --temps= --kind="),
    c("escalate eval", 1, MANY, "--rates= --thresholds="),
    c(
        "escalate decide",
        1,
        1,
        "--model= --threshold= --temps= --raw --attempt=",
    ),
    c(
        "compose",
        2,
        2,
        "--budget= --partitions= --per-leaf= --chunks= --k= --max-sketch= --sketch-stop= --span-reads= --min-overlap= \
         --scoring= --no-compress --dedupe --sketch-ram-mb= --sliced= --count-uses --render --chat",
    ),
    c(
        "compose-batch",
        2,
        2,
        "--budget= --partitions= --per-leaf= --chunks= --k= --max-sketch= --sketch-stop= --span-reads= --min-overlap= \
         --scoring= --no-compress --dedupe --sketch-ram-mb= --sliced= --count-uses",
    ),
    c(
        "explain",
        2,
        2,
        "--budget= --partitions= --per-leaf= --chunks= --k= --max-sketch= --sketch-stop= --span-reads= --min-overlap= \
         --scoring= --no-compress --dedupe --sketch-ram-mb= --sliced= --count-uses --table --depth=",
    ),
    c("import", 2, 2, "--nxs --wear-ledger= --enforce-wear"),
    c("export", 1, 2, "--nxs"),
    c("table show", 1, 1, "--sheet= --rows= --no-cache"),
    c("table check", 1, 1, "--no-cache"),
    c("table eval", 2, 2, "--no-cache"),
    c("view new", 2, 2, "--sheet="),
    c("view check", 1, 1, "--no-cache --verify"),
    c("sweep-slices", 2, 2, "--max-docs= --max-bytes= --count-uses"),
    c("compose-bench", 0, 0, "--store= --dir= --queries= --budget="),
    c("route-calib", 0, 0, "--dir= --store="),
    c("route-bench", 0, 0, "--dir= --sketch-bits= --store="),
    c(
        "mcp",
        0,
        0,
        "--store=* --partitions= --trust=* --trust-file= --guards= --sketch-ram-mb= --cache-mb= --sliced= \
         --allow-store-write --max-writes= --body= --code-root= --code-index= --allow-write --stores= --vault-key-dir= \
         --journal-root= --doctwin-root= --lessons= --pack-inbox= --count-uses",
    ),
    c("db init", 1, 1, "--name="),
    c("db commit", 1, 1, "--add=* --remove=*"),
    c("db verify", 1, 1, "--generation= --full"),
    c("db log", 1, 1, "--last="),
    c("db show", 1, 1, "--generation= --files"),
    // The body of an embodied agent.
    c("body init", 1, 1, ""),
    c("body status", 1, 1, ""),
    c("body verify", 1, 1, "--head="),
    c("body fold", 1, 1, ""),
    c("body trim", 1, 1, "--keep="),
    c("body observe", 1, 1, "--app= --tree= --frame= --width= --height="),
    c("body record", 1, 1, "--from= --kind= --target~ --to= --ok --fail"),
    c("body label", 3, 3, ""),
    c("body a11y", 1, 1, "--app="),
    c("body plan", 1, 1, "--from= --to= --to-label= --min-reliability="),
    c("body task add", 2, 2, "--parent= --check~ --max-attempts= --done-type="),
    c("body task dep", 3, 3, ""),
    c("body task next", 1, 1, "--limit="),
    c("body task start", 2, 2, "--lease-secs="),
    c(
        "body task finish",
        2,
        2,
        "--token= --ok --fail --result~ --proof= --task-type=",
    ),
    c("body task recover", 1, 1, "--now="),
    c("body task list", 1, 1, ""),
    c("body task checklist", 1, 1, ""),
    c("body skill list", 1, 1, "--app= --intent="),
    c(
        "body skill compile",
        2,
        2,
        "--from= --goal= --min-successes= --intent= --typing=",
    ),
    c("body skill suggest", 1, 1, "--app= --min-successes="),
    c("body skill export", 2, 2, ""),
    c("body skill import", 2, 2, "--peer"),
    c("body skill forget", 2, 2, ""),
    c("body skill runs", 1, 1, ""),
    c("body skill step-done", 3, 3, ""),
    c("body gap list", 1, 1, "--app="),
    c("body gap note", 1, 1, "--app= --intent= --reason="),
    c(
        "body gap reports",
        1,
        1,
        "--app= --app-version= --min-count= --key-dir=",
    ),
    c("body gap forget", 1, 1, "--app= --intent="),
    c("body competence assess", 2, 2, "--at="),
    c("body competence report", 1, 1, ""),
    c("body competence record", 2, 2, "--ok --fail --weight="),
    c("body competence seed", 1, 1, "--app= --skills"),
    c("body trail touch", 3, 3, ""),
    c("body trail end", 2, 2, ""),
    c("body trail recall", 2, 2, "--kind= --limit= --at="),
    c("body trail save", 4, 4, ""),
    c("body trail get", 2, 2, ""),
    c("body trail forget", 2, 2, ""),
    c("body wait observe", 4, 4, ""),
    c("body wait recommend", 3, 3, "--at="),
    c("body done register", 2, 2, ""),
    c("body done list", 1, 1, ""),
    c("body done check", 3, 3, ""),
    c("body journal pending", 1, 1, "--root="),
    c("body journal status", 2, 2, "--root="),
    c("body journal approve", 2, 2, "--root="),
    c("body journal undo", 2, 2, "--root="),
    c(
        "body vault put",
        2,
        2,
        "--value-file= --allow=* --ask-first --max-per-day= --key-dir=",
    ),
    c("body vault list", 1, 1, "--key-dir="),
    c("body vault forget", 2, 2, "--key-dir="),
    c(
        "body advert",
        1,
        1,
        "--profile= --os= --cap=* --sandbox=* --app=* --device=* --witness --ttl-s= --withdraw --key-dir=",
    ),
    c("body witness sign", 2, 2, "--key-dir="),
    c("body witness attach", 3, 3, ""),
    c("body witness list", 2, 2, ""),
    c("body pack key", 1, 1, "--key-dir= --no-pq"),
    c(
        "body pack export",
        1,
        1,
        "--key-dir= --app=* --out= --labels --no-skills --no-atlas --no-pq",
    ),
    c("body pack verify", 1, 1, "--file= --trust=* --trust-file= --key-dir="),
    c(
        "body pack import",
        1,
        1,
        "--file= --trust=* --trust-file= --key-dir= --only=",
    ),
    c("body saga list", 1, 1, "--session= --limit="),
    c(
        "body saga record",
        1,
        1,
        "--session= --kind= --target~ --reversibility= --comp-kind= --comp-target~ --comp-payload~ \
         --approved-by-person",
    ),
    c("body saga rollback", 2, 2, "--limit="),
    c("body explain", 2, 2, "--app= --at="),
    c("body history", 1, 1, "--at="),
    c("body fork", 2, 2, "--at="),
    c("body log", 1, 1, "--from= --to= --limit="),
    // Source code of a project.
    c("code index", 1, 1, "--index="),
    c("code outline", 2, 2, "--index="),
    c("code find", 2, 2, "--index= --limit="),
    c("code refs", 2, 2, "--index= --limit="),
    c("code callers", 2, 2, "--index= --limit="),
    c("code read", 2, 2, "--index="),
    c("code replace", 2, 2, "--sha= --text-file= --body= --index="),
    c("code undo", 2, 2, "--body= --index="),
    c("code edits", 1, 1, "--limit="),
    c("code bench", 1, 1, "--index="),
    // Notebook and roles.
    c("notebook pick-role", 2, 2, ""),
    c("notebook passage", 2, 2, ""),
    c("notebook prompt", 1, 2, "--overview --doc=* --topic=* --model~"),
    c(
        "notebook check",
        1,
        2,
        "--overview --answer-file= --doc=* --topic=* --expect= --model~",
    ),
    c("roles import", 2, 2, "--upstream~ --out="),
    c("roles pick", 2, 2, "--mode= --k="),
    c("roles eval", 2, 2, "--mode= --k="),
    // Routed stores.
    c(
        "store build",
        2,
        2,
        "--sketch-bits= --compress= --wear-ledger= --enforce-wear",
    ),
    c(
        "store query",
        2,
        2,
        "--k= --max-sketch= --limit= --read-topics --variants= --sketch-ram-mb= --cache-mb= --sliced=",
    ),
    c(
        "store batch",
        2,
        2,
        "--limit-queries= --k= --max-sketch= --read-topics --sketch-ram-mb= --cache-mb= --sliced=",
    ),
    c(
        "store concurrency",
        2,
        2,
        "--threads= --per-thread= --pool= --zipf= --seed= --cache-mb= --read-topics --k= --max-sketch= \
         --sketch-ram-mb= --sliced=",
    ),
    c("store slice", 1, 1, "--max-groups= --wear-ledger= --enforce-wear"),
    c("store slice-check", 2, 2, "--limit-queries="),
    c(
        "store teach",
        1,
        1,
        "--leaf= --file= --id= --source~ --sketch-ram-mb= --sliced= --wear-ledger= --enforce-wear",
    ),
    c(
        "store forget",
        2,
        2,
        "--sketch-ram-mb= --sliced= --wear-ledger= --enforce-wear",
    ),
    c("store research-lookup", 2, 2, "--no-count"),
    c(
        "store research-remember",
        2,
        2,
        "--leaf= --file= --title~ --ttl-days= --sketch-ram-mb= --sliced= --wear-ledger= --enforce-wear",
    ),
    c(
        "store import",
        2,
        2,
        "--leaf= --name= --chunk-chars= --timeout= --sketch-ram-mb= --sliced= --wear-ledger= --enforce-wear",
    ),
    c("store op", 1, 1, "--write"),
    c("store stats", 1, 1, ""),
    c("store passages", 1, 1, "--topic= --limit= --offset="),
    c("store compact", 1, 1, "--no-slice --wear-ledger= --enforce-wear"),
    c("store index-ids", 1, 1, ""),
    c("store log", 1, 1, "--last="),
    c("store history", 1, 1, "--at="),
    c("store edit-bench", 2, 2, "--n= --sketch-ram-mb= --sliced="),
    c(
        "store tiers _ init",
        0,
        0,
        "--warm= --archive= --warm-after= --archive-after= --promote-uses= --hot-max-bytes=",
    ),
    c(
        "store tiers _ policy",
        0,
        0,
        "--warm-after= --archive-after= --promote-uses= --hot-max-bytes=",
    ),
    c("store tiers _ status", 0, 0, ""),
    c("store tiers _ plan", 0, 0, ""),
    c("store tiers _ verify", 0, 0, ""),
    c("store tiers _ claim", 0, 0, ""),
    c(
        "store tiers _ apply",
        0,
        0,
        "--wear-ledger= --dry-run --remove-unlisted",
    ),
    c(
        "store tiers _ move",
        0,
        0,
        "--to= --part=* --all --wear-ledger= --dry-run",
    ),
    c("store tiers _ detach", 1, 1, "--to="),
    c("store tiers _ attach", 1, 1, "--wear-ledger="),
    c("store tiers _ deleted", 1, 1, ""),
    c("tiers verify-seals", 1, 1, ""),
    // Sharing.
    c(
        "serve",
        1,
        1,
        "--addr= --token= --tls-cert= --tls-key= --max-conns= --tenants= --revocations-key= --packs \
         --receipt-log-key= --embodied --warn-k= --count-uses",
    ),
    c("serve-audit verify", 1, 1, "--head="),
    c("serve-tenants digest", 0, 0, ""),
    c("serve-tenants check", 2, 2, ""),
    c("snapshot create", 2, 2, "--label~ --key-dir="),
    c("snapshot verify", 1, 1, "--trust=* --pin-root="),
    c(
        "snapshot serve",
        1,
        1,
        "--bind= --users= --public --no-rate-limit --max-conns= --max-conns-per-ip= --max-inflight-per-user= \
         --per-ip-per-min= --per-user-per-min= --client-ip-header=",
    ),
    c("snapshot new-token", 0, 0, ""),
    c("snapshot pull", 2, 2, "--trust=* --pin-root="),
    c("snapshot query", 3, 3, "--trust=* --pin-root="),
    c("snapshot bench", 2, 2, "--work= --n="),
    c("replica catalog", 1, 1, "--gen="),
    c("replica sync", 2, 2, ""),
    c(
        "replica pull-packs",
        1,
        1,
        "--from= --tls-ca= --server-name= --revocations-key=",
    ),
    c("branch init", 1, 1, ""),
    c("branch list", 1, 1, ""),
    c("branch verify", 1, 1, ""),
    c("branch create", 2, 2, "--from="),
    c("branch delete", 2, 2, ""),
    c("branch commit", 2, 2, "--put=2* --delete=* -m~"),
    c("branch snapshot", 3, 3, "-m~"),
    c("branch diff", 3, 3, ""),
    c("branch log", 2, 2, "--limit="),
    c("branch merge", 3, 3, "--strategy= -m~"),
    c("branch apply", 3, 3, "--from=* --dry-run"),
    // Lessons and other stores.
    c("lessons record-failure", 3, 3, "--context~"),
    c("lessons record-fix", 3, 3, "--source~"),
    c("lessons lookup", 3, 3, ""),
    c("lessons similar", 3, 3, ""),
    c("lessons verify", 2, 2, ""),
    c("lessons fixes", 2, 2, ""),
    c("lessons delete", 2, 2, ""),
    c("lessons list", 1, 1, "--tool= --status="),
    c("lessons stats", 1, 1, ""),
    c("lessons digest", 1, 1, ""),
    c("lessons compact", 1, 1, ""),
    c("lessons fold", 1, 1, ""),
    c("lessons merge-families", 1, 1, ""),
    c("lessons import-history", 2, 2, ""),
    c("lessons query", 2, 2, ""),
    c("engram put", 3, 3, ""),
    c("engram get", 2, 2, ""),
    c("engram inspect", 1, 1, ""),
    c("catdb-bridge export", 2, 2, "--max-snippet="),
    c("catdb-bridge query", 1, 1, "--prefix~ --keyword~ --store="),
    c("bandwidth-plan", 1, 1, "--devices="),
    // Wave N11 real binary callers: RS(8,4), Nexus-KV2, and Kai's 4-question Pre-Download Physics.
    c("rs84-selfcheck", 0, 0, ""),
    c("rs84-file", 1, 1, ""),
    c("kv2-verify", 0, 0, ""),
    c(
        "physics-check",
        0,
        0,
        "--active-gib= --total-gib= --ssd-gbps= --ram-gbps= --pcie-gbps= --host-ram-gib=",
    ),
    // Guards and reports.
    c("safeguards card", 1, 1, "--template= --repo= --sign= --out= --label~"),
    c(
        "safeguards data",
        1,
        1,
        "--field= --after~ --category-field= --limit= --sign= --out= --label~",
    ),
    c(
        "safeguards verify",
        1,
        1,
        "--trust=* --trust-file= --revoke=* --revoke-file= --input=*",
    ),
    c("tools route", 1, 1, "--request= --mode= --called~ --max-tools="),
    c("topic-guard define", 3, 3, "--disabled"),
    c("topic-guard toggle", 2, 2, "--enable --disable --for-hours="),
    c("topic-guard eval", 2, 2, ""),
    c("topic-guard list", 1, 1, ""),
];

/// Options that do nothing without another one: how the command's name begins (empty: every command), the option, and
/// its partners, of which one is enough. Said out loud, because the person asked for something that would not happen: a
/// budget that is enforced, the name a certificate must carry, the undo action of a step.
///
/// Commands that check such a pair themselves (`--tls-cert` with `--tls-key`, `--out` with `--sign`) are not listed.
const NEEDS: &[(&str, &str, &[&str])] = &[
    ("", "--enforce-wear", &["--wear-ledger"]),
    ("", "--server-name", &["--tls-ca"]),
    ("safeguards", "--label", &["--sign"]),
    ("body saga record", "--comp-target", &["--comp-kind"]),
    ("body saga record", "--comp-payload", &["--comp-kind"]),
    ("serve", "--warn-k", &["--packs", "--embodied"]),
];

/// The two lines at the end of the help text about the wear options, which many commands take.
const WEAR_HELP: &str = "  --wear-ledger FILE [--enforce-wear]";

/// One option of a command, read from the table.
struct Opt {
    /// The option as typed, `--full`.
    name: &'static str,
    /// Words that follow it (0 for a switch).
    values: usize,
    /// It may be given more than once, and every one counts.
    repeats: bool,
    /// Its value may be blank.
    blank: bool,
}

impl Opt {
    /// Reads one entry of the table; the forms are listed at [`Command`].
    fn parse(entry: &'static str) -> Opt {
        let (entry, repeats) = match entry.strip_suffix('*') {
            Some(e) => (e, true),
            None => (entry, false),
        };
        let one = |name, blank| Opt {
            name,
            values: 1,
            repeats,
            blank,
        };
        if let Some(name) = entry.strip_suffix('=') {
            return one(name, false);
        }
        if let Some(name) = entry.strip_suffix('~') {
            return one(name, true);
        }
        match entry.split_once('=') {
            Some((name, n)) => Opt {
                name,
                values: n.parse().unwrap_or(1),
                repeats,
                blank: false,
            },
            None => Opt {
                name: entry,
                values: 0,
                repeats: true,
                blank: false,
            },
        }
    }
}

/// Why a command line was refused.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    /// One sentence for the person.
    pub message: String,
    /// The command it is about, as named in the table; for [`help_lines`].
    pub command: &'static str,
}

/// Finds the command that `args` name: the one with the longest name that fits, and the position of the first word
/// after that name.
fn find(args: &[String]) -> Option<(&'static Command, usize)> {
    COMMANDS
        .iter()
        .filter_map(|c| {
            let n = c.name.split(' ').count();
            let fits = args.len() >= n
                && c.name.split(' ').zip(args).all(|(want, got)| {
                    if want == "_" {
                        !got.starts_with("--")
                    } else {
                        want == got
                    }
                });
            fits.then_some((c, n))
        })
        .max_by_key(|(_, n)| *n)
}

/// A word of the person's line for a message: at most 80 characters, control characters shown as escapes.
///
/// Security: a pasted line cannot move the cursor or forge a second message (CWE-117, CWE-150).
fn shown(word: &str) -> String {
    let short: String = word.chars().take(80).collect();
    let dots = if short.len() < word.len() { "..." } else { "" };
    format!(
        "{}{dots}",
        short
            .escape_debug()
            .to_string()
            .replace("\\'", "'")
            .replace("\\\"", "\"")
    )
}

/// Checks the words after the command's name: files, folders and texts first, then only options that the command has,
/// each with its value. A command that is not in the table is left to the program, which answers that it does not know
/// it.
///
/// `args` is the line without the program's own name. A word that begins with `--` and a letter is an option unless it
/// holds a space, so that a question like `--what does this do` can still be asked; `-` alone is stdin.
///
/// SECURITY: a value, or a word that is one too many, can be a token or a password typed in the wrong place. A refusal
/// names options only, and tells the place of any other word instead of the word (CWE-209, CWE-532).
///
/// SECURITY: the look-up functions of the program answer "not given" for a mistyped option, for one without its value
/// and for a second one of the same name. A limit, a trust key or an address would be lost and the command would still
/// run. So a line that is not fully understood stops here, before anything is read or written (CWE-636, CWE-754).
pub fn check(args: &[String]) -> Result<(), Refused> {
    let Some((cmd, from)) = find(args) else {
        return Ok(());
    };
    let refuse = |message: String| {
        Err(Refused {
            message,
            command: cmd.name,
        })
    };
    let options: Vec<Opt> = cmd.options.split_whitespace().map(Opt::parse).collect();
    let dashed = |w: &str| {
        w.strip_prefix("--")
            .is_some_and(|r| r.starts_with(|c: char| c.is_alphabetic()))
            && !w.contains(char::is_whitespace)
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut words = 0;
    let mut i = from;
    while let Some(w) = args.get(i) {
        let w = w.as_str();
        let Some(opt) = options.iter().find(|o| o.name == w) else {
            // SECURITY: what follows a `=` is not repeated: it may be a token.
            let name = w.split_once('=').map_or(w, |(name, _)| name);
            if dashed(w) {
                return refuse(match options.iter().find(|o| o.name == name) {
                    Some(o) if o.values > 0 => {
                        format!("write {name} and its value as two words, with a space instead of the =")
                    }
                    Some(_) => format!("{name} is a switch: write it alone, without = and a value"),
                    None => format!("this command has no option {}", shown(name)),
                });
            }
            words += 1;
            if !seen.is_empty() || words > cmd.words.1 {
                return refuse(
                    if w.len() > 1 && w.starts_with('-') && !w.starts_with("--") && !name.contains(char::is_whitespace)
                    {
                        format!("this command has no option {}", shown(name))
                    } else {
                        format!(
                            "word {} after nxdb is one too many: files, folders and texts come before the options, and \
                             a text with spaces needs quotes",
                            i + 1
                        )
                    },
                );
            }
            i += 1;
            continue;
        };
        if words < cmd.words.0 {
            return refuse("put the file or folder first, then the options".into());
        }
        // A key list may hold comment lines, so `#...` is no key either: `--revoke "$BAD"` must name one.
        let is_key = matches!(w, "--trust" | "--revoke");
        let usable = |v: &String| {
            let t = v.trim();
            !dashed(v) && (opt.blank || !t.is_empty()) && !(is_key && t.starts_with('#'))
        };
        if !(1..=opt.values).all(|n| args.get(i + n).is_some_and(usable)) {
            return refuse(match opt.values {
                0 | 1 => format!("{w} needs a value"),
                n => format!("{w} needs {n} values"),
            });
        }
        if seen.contains(&w) && !opt.repeats {
            let more = if w.ends_with("-file") {
                ": put everything into one file"
            } else {
                ""
            };
            return refuse(format!("{w} can be given only once{more}"));
        }
        seen.push(w);
        i += 1 + opt.values;
    }
    for (command, option, partners) in NEEDS {
        if cmd.name.starts_with(command) && seen.contains(option) && !partners.iter().any(|p| seen.contains(p)) {
            return refuse(format!("{option} does nothing without {}", partners.join(" or ")));
        }
    }
    // The question of a notebook is the one word that an option replaces.
    if cmd.name.starts_with("notebook ") && seen.contains(&"--overview") && words > 1 {
        return refuse("give a question or --overview, not both".into());
    }
    Ok(())
}

/// The name in the table of the command that `args` calls.
pub fn command_of(args: &[String]) -> Option<&'static str> {
    find(args).map(|(cmd, _)| cmd.name)
}

/// [`command_of`], or the beginning of a command when `args` stops before its name is complete (`store tiers`): the words
/// of `args` as far as some command begins with them.
pub fn command_like(args: &[String]) -> Option<String> {
    if let Some(name) = command_of(args) {
        return Some(name.to_string());
    }
    let begins = |words: &[String]| {
        let fits = |c: &Command| {
            let mut name = c.name.split(' ');
            words.iter().all(|w| name.next() == Some(w.as_str()))
        };
        COMMANDS.iter().any(fits)
    };
    let n = (1..=args.len()).take_while(|&n| begins(&args[..n])).last()?;
    Some(args[..n].join(" "))
}

/// The lines of the help text `usage` that are about `command` (a name from the table), so that a person who mistyped
/// one option sees the options of that command and not all of them.
pub fn help_lines(usage: &str, command: &str) -> String {
    let mut entries: Vec<String> = Vec::new();
    for line in usage.lines() {
        match entries.last_mut() {
            // Further lines of an entry are set in by three spaces or more.
            Some(e) if line.starts_with("   ") => {
                e.push('\n');
                e.push_str(line);
            }
            _ => entries.push(line.to_string()),
        }
    }
    let mut names = command.split(' ').filter(|w| *w != "_");
    let first = names.next().unwrap_or("");
    let rest: Vec<&str> = names.collect();
    let about = |e: &str| {
        let head = e.trim_start().strip_prefix("nxdb ").unwrap_or("");
        let mut words = head
            .split(|c: char| c.is_whitespace() || c == '|')
            .filter(|w| !w.is_empty());
        words.next() == Some(first) && rest.iter().all(|r| words.clone().any(|w| w == *r))
    };
    let mut found: Vec<&str> = entries.iter().map(String::as_str).filter(|e| about(e)).collect();
    if found.is_empty() {
        return usage.to_string();
    }
    if found.iter().any(|e| e.contains("[flags of compose")) {
        found.extend(
            entries
                .iter()
                .map(String::as_str)
                .filter(|e| e.starts_with("  nxdb compose ")),
        );
    }
    let mut text = found.join("\n");
    // Many commands take the wear options, so the help names them once, at its end: shown here as well, because a
    // mistyped `--enforce-wear` is looked up in these lines.
    let takes = |o: &str| table().any(|(name, options)| name == command && options.contains(&o));
    if takes("--wear-ledger") && takes("--enforce-wear") {
        if let Some(at) = usage.find(WEAR_HELP) {
            for line in usage[at..].lines().take(2) {
                text.push('\n');
                text.push_str(line);
            }
        }
    }
    format!("usage:\n{text}\n  (all commands: nxdb help)")
}

/// Name and options of every command, for tests that compare the table with the help text and the documents.
pub fn table() -> impl Iterator<Item = (&'static str, Vec<&'static str>)> {
    COMMANDS.iter().map(|c| {
        (
            c.name,
            c.options.split_whitespace().map(|o| Opt::parse(o).name).collect(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks a line given as words; the message of a refusal.
    fn line(words: &[&str]) -> Result<(), String> {
        check(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()).map_err(|r| r.message)
    }

    #[test]
    fn a_line_that_is_understood_passes() {
        for ok in [
            &["detect", "/data"][..],
            &["store", "query", "s", "a question", "--k", "5", "--read-topics"],
            &["compose", "s", "-", "--render"],
            &["compose", "s", "--what does --k do", "--k", "5"],
            &["notebook", "prompt", "s", "--overview"],
            &[
                "pack",
                "p",
                "--seg",
                "text",
                "a",
                "a.txt",
                "--seg",
                "text",
                "b",
                "b.txt",
                "--chunk-kb",
                "64",
            ],
            &[
                "branch", "commit", "r", "main", "--put", "k", "f", "--delete", "x", "-m", "a -- b",
            ],
            &[
                "store",
                "tiers",
                "s",
                "move",
                "--to",
                "warm",
                "--part",
                "p1",
                "--part",
                "p2",
                "--dry-run",
            ],
            &["key", "k"],
            &["key", "rotate", "k", "--out", "new"],
            &["escalate", "eval", "a", "b", "c", "--rates", "0.1"],
            &[
                "store",
                "research-remember",
                "s",
                "https://e.org",
                "--leaf",
                "a/b",
                "--file",
                "-",
                "--title",
                "",
            ],
            // A text or number of its own may begin with one dash.
            &["lessons", "lookup", "s", "tool", "-1"],
            &["cat", "p", "seg", "--offset", "0", "--len", "-1"],
            // Dashes alone are a text, for example the line that ends the header of a file.
            &["safeguards", "data", "f", "--after", "---"],
            // Documented for the editors of a store, although only the readers use it.
            &["store", "forget", "s", "3", "--sketch-ram-mb", "64"],
            &["serve", "s", "--embodied", "--warn-k", "5"],
            &["snapshot", "create", "s", "d", "--label", "nightly"],
            // The program itself answers for a command it does not have and for words that are missing.
            &["no-such-command", "--x"],
            &["store", "query"],
            &[],
        ] {
            assert_eq!(line(ok), Ok(()), "{ok:?}");
        }
    }

    #[test]
    fn a_line_that_is_not_understood_is_refused() {
        for (bad, says) in [
            (
                &["pack", "p", "--enforce-waer"][..],
                "this command has no option --enforce-waer",
            ),
            (
                &["serve", "s", "--tenant", "t.json"],
                "this command has no option --tenant",
            ),
            (
                &["snapshot", "serve", "d", "--addr", "127.0.0.1:1"],
                "this command has no option --addr",
            ),
            (&["detect", "--deep", "/data"], "this command has no option --deep"),
            (&["ls", "p", "-v"], "this command has no option -v"),
            (&["serve", "s", "--tenants"], "--tenants needs a value"),
            (&["serve", "s", "--tenants", "--packs"], "--tenants needs a value"),
            (&["serve", "s", "--tenants", " "], "--tenants needs a value"),
            (
                &["verify", "p", "--sig", "s", "--trust", "# none"],
                "--trust needs a value",
            ),
            (&["pack", "p", "--seg", "text", "a"], "--seg needs 3 values"),
            (
                &["serve", "s", "--addr", "a", "--addr", "b"],
                "--addr can be given only once",
            ),
            (
                &["verify", "p", "--revoke-file", "a", "--revoke-file", "b"],
                "--revoke-file can be given only once: put everything into one file",
            ),
            (
                &["store", "query", "--k", "5", "s", "q"],
                "put the file or folder first, then the options",
            ),
            (
                &["pack", "p", "--enforce-wear"],
                "--enforce-wear does nothing without --wear-ledger",
            ),
            (
                &["safeguards", "card", "c.md", "--label", "me"],
                "--label does nothing without --sign",
            ),
            (
                &["body", "saga", "record", "b", "--comp-target", "t"],
                "--comp-target does nothing without --comp-kind",
            ),
            (
                &["serve", "s", "--warn-k", "5"],
                "--warn-k does nothing without --packs or --embodied",
            ),
            (
                &["db", "verify", "d", "--full=true"],
                "--full is a switch: write it alone, without = and a value",
            ),
            (
                &["notebook", "prompt", "s", "a question", "--overview"],
                "give a question or --overview, not both",
            ),
        ] {
            assert_eq!(line(bad), Err(says.to_string()), "{bad:?}");
        }
        for (extra, at) in [
            (&["ls", "a", "b"][..], 3),
            (&["store", "query", "s", "two", "words"], 5),
            (&["ls", "p", "--chunks", "x"], 4),
        ] {
            let e = line(extra).unwrap_err();
            assert!(
                e.starts_with(&format!("word {at} after nxdb is one too many")),
                "{extra:?}: {e}"
            );
        }
    }

    /// The refusal does not repeat a value or a word too many (it may be a token) and shows no control characters.
    #[test]
    fn a_refusal_is_safe_to_print() {
        for secret in [
            &["serve", "s", "--token=HUSH-7"][..],
            &["serve", "s", "--tokn=HUSH-7"],
            &["serve", "s", "-token=HUSH-7"],
            &["serve", "s", "--token=HUSH 7"],
            &["serve", "s", "--token", "a", "HUSH-7"],
            &["serve-tenants", "digest", "HUSH-7"],
            &["body", "vault", "put", "b", "pin", "HUSH-7", "--key-dir", "k"],
        ] {
            let e = line(secret).unwrap_err();
            assert!(!e.contains("HUSH"), "{secret:?}: {e}");
        }
        let e = line(&["ls", "p", "--\u{fc}\u{1b}[2Jok"]).unwrap_err();
        assert!(e.contains("no option") && !e.chars().any(char::is_control), "{e:?}");
        let e = line(&["ls", "p", &format!("--{}", "x".repeat(5000))]).unwrap_err();
        assert!(e.contains("no option") && e.len() < 300, "{}", e.len());
    }

    #[test]
    fn the_help_shown_is_that_of_the_command() {
        let usage = "usage:\n  nxdb ls <p> [--chunks]\n  nxdb store query <s>\n     [--k N]\n  nxdb store log <s>\n  nxdb body log <b>";
        let h = help_lines(usage, "store query");
        assert!(h.contains("nxdb store query <s>\n     [--k N]"), "{h}");
        assert!(!h.contains("log") && !h.contains("ls <p>"), "{h}");
        // The wear options are named once for all commands that take them, and shown with each of these.
        let usage =
            "usage:\n  nxdb pack <p>\n  nxdb ls <p>\n  --wear-ledger FILE [--enforce-wear]: pack\n      too\n  more";
        let h = help_lines(usage, "pack");
        assert!(h.contains("--enforce-wear]: pack\n      too\n  (all"), "{h}");
        assert!(!help_lines(usage, "ls").contains("wear"));
        // A command without a line of its own gets the whole text.
        assert_eq!(help_lines(usage, "nothing"), usage);
    }

    /// Two entries for one command, or two equal options in one, would make the table answer for the wrong one.
    #[test]
    fn the_table_has_no_doubles() {
        let mut names = std::collections::BTreeSet::new();
        for (name, options) in table() {
            assert!(names.insert(name), "{name} is there twice");
            let set: std::collections::BTreeSet<_> = options.iter().collect();
            assert_eq!(set.len(), options.len(), "{name} has an option twice");
            assert!(
                options.iter().all(|o| o.starts_with("--") || *o == "-m"),
                "{name}: {options:?}"
            );
        }
    }
}

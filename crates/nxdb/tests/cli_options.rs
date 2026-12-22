//! A mistyped option of the `nxdb` program is an error, for every command; and the table that says which options a
//! command has agrees with the help text in both directions.
//!
//! Why: before 2026-12-22 almost every command skipped an option it did not know without a word. A person who asked
//! for a limit, an address or a tenants file could get a run without it (CWE-636, CWE-754).
//!
//! Input: the built program and its help text. Output: a failure that names the command and the option. The refused
//! lines name files that do not exist; nothing outside the test's temporary folder is read or written.
//!
//! Security: the program is found through `CARGO_BIN_EXE_nxdb`, never through `PATH` (CWE-426).

use nxdb::cli_options::{help_lines, table};
use std::process::{Command, Output};

/// Runs `nxdb` with `args`.
fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("nxdb starts")
}

/// The help text.
fn help() -> String {
    String::from_utf8(nxdb(&["help"]).stdout).expect("the help text is UTF-8")
}

/// The `--options` that `text` names, without the marks around them.
fn options_in(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| (w.len() > 2 && w.starts_with("--")) || *w == "-m")
}

#[test]
fn every_option_of_the_table_is_in_the_help_of_its_command() {
    let help = help();
    // The one option pair that a line at the end adds to commands by name; `--enforce-wear` goes with every ledger.
    let at = help
        .find("  --wear-ledger FILE [--enforce-wear]")
        .expect("the line about the wear ledger");
    let wear: String = help[at..].lines().take(2).collect();
    let mut missing = Vec::new();
    for (name, options) in table() {
        let own = help_lines(&help, name);
        assert!(own.len() < help.len(), "the help text has no line about nxdb {name}");
        for o in options {
            let by_wear = match o {
                "--wear-ledger" => [", ", ": ", "and "]
                    .iter()
                    .any(|b| wear.contains(&format!("{b}{name}"))),
                "--enforce-wear" => true,
                _ => false,
            };
            if !by_wear && !options_in(&own).any(|w| w == o) {
                missing.push(format!("{name} {o}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "options that the help text does not name: {missing:?}"
    );
}

#[test]
fn every_option_of_the_help_text_is_in_the_table() {
    let help = help();
    let table: Vec<(&str, Vec<&str>)> = table().collect();
    let mut missing = Vec::new();
    let mut checked = 0;
    let lines: Vec<&str> = help.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(head) = line.strip_prefix("  nxdb ") else {
            continue;
        };
        // One entry of the help text with its further lines.
        let mut entry = head.to_string();
        for l in lines[i + 1..].iter().take_while(|l| l.starts_with("   ")) {
            entry.push('\n');
            entry.push_str(l);
        }
        // The commands it may speak of: same first word, all other words of the name somewhere in it.
        let has = |w: &str| {
            entry
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .any(|x| x == w)
        };
        let about: Vec<&(&str, Vec<&str>)> = table
            .iter()
            .filter(|(n, _)| {
                n.split(' ').next() == head.split([' ', '|']).next() && n.split(' ').filter(|w| *w != "_").all(has)
            })
            .collect();
        assert!(
            !about.is_empty() || head.starts_with("help"),
            "no command of the table fits: nxdb {head}"
        );
        for o in options_in(&entry) {
            checked += 1;
            if !matches!(o, "--help") && !about.iter().any(|(_, options)| options.contains(&o)) {
                missing.push(format!("{o} in: nxdb {head}"));
            }
        }
    }
    assert!(
        checked > 300,
        "only {checked} options were found; did the help text change shape?"
    );
    assert!(missing.is_empty(), "options that no command takes: {missing:?}");
}

/// Every command, called with an option it does not have, ends with code 2 before it does anything, names the option
/// and shows its own help lines only.
#[test]
fn every_command_refuses_an_option_it_does_not_have() {
    let all = help().lines().count();
    for (name, _) in table() {
        // `_` stands for a folder of the person's own.
        let line: Vec<&str> = name
            .split(' ')
            .map(|w| if w == "_" { "no-such-folder" } else { w })
            .collect();
        let out = nxdb(&[&line[..], &["--no-such-option"]].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}: {err}");
        assert!(
            err.starts_with("nxdb: this command has no option --no-such-option\n"),
            "{name}: {err}"
        );
        assert!(out.stdout.is_empty(), "{name} printed a result");
        let last = name.split(' ').next_back().unwrap();
        assert!(err.contains("nxdb ") && err.contains(last), "{name}: {err}");
        assert!(err.lines().count() < all / 4, "{name} shows the whole help text");
    }
}

/// The lines from the report of 2026-12-22: each ran without what was asked for.
#[test]
fn safety_options_are_never_lost() {
    let d = std::env::temp_dir().join(format!("nxdb-cli-options-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let (note, out, ledger) = (d.join("note.txt"), d.join("new.nxdbp"), d.join("wear.json"));
    std::fs::write(&note, "words").unwrap();
    let (n, o, l) = (note.to_str().unwrap(), out.to_str().unwrap(), ledger.to_str().unwrap());
    let pack = ["pack", o, "--seg", "table", "note", n];
    for (more, says) in [
        (
            &["--wear-ledger", l, "--enforce-waer"][..],
            "this command has no option --enforce-waer",
        ),
        (&["--enforce-wear"], "--enforce-wear does nothing without --wear-ledger"),
        (&["--wear-ledger"], "--wear-ledger needs a value"),
        (&["--wear-ledger=x"], "write --wear-ledger and its value as two words"),
    ] {
        let r = nxdb(&[&pack[..], more].concat());
        let err = String::from_utf8_lossy(&r.stderr);
        assert_eq!(r.status.code(), Some(2), "{more:?}: {err}");
        assert!(err.contains(says), "{more:?}: {err}");
        assert!(!out.exists() && !ledger.exists(), "{more:?} wrote a file");
    }
    // The same line without the mistake works.
    let r = nxdb(&pack);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(out.exists());
    std::fs::remove_dir_all(&d).unwrap();
}

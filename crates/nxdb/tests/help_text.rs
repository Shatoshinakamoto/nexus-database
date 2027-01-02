//! The help text of the `nxdb` program (`nxdb help`) names every command and every option that the program reads.
//!
//! Why: the site's command reference, its page checker and most people take the help text as the full list. On
//! 2026-12-22 about 40 options and 25 commands worked but were missing there, among them security options such as
//! `--pin-root` and `--no-pq`. A command that nobody can see is also a command that nobody reviews (NIST SA-5, CM-7).
//!
//! Input: the source file of the program (compiled in, trusted) and the output of the built program.
//! Output: a failure that names what is missing. It starts one process and writes no file.
//!
//! Security: no untrusted input. The program is found through `CARGO_BIN_EXE_nxdb`, never through `PATH` (CWE-426).

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::LazyLock;

/// Source of the program; the test reads which words its code looks for. With line feeds only: git on Windows can check
/// the file out with carriage returns, and then the end of a function would not be found.
static SOURCE: LazyLock<String> = LazyLock::new(|| include_str!("../src/bin/nxdb.rs").replace("\r\n", "\n"));

/// Output of `nxdb help`.
fn help() -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .arg("help")
        .output()
        .expect("nxdb starts");
    assert!(out.status.success(), "nxdb help must end with code 0");
    String::from_utf8(out.stdout).expect("the help text is UTF-8")
}

/// The code without the help text itself, so that a word counts only when the program looks for it.
fn code() -> &'static str {
    let start = SOURCE.find("const USAGE").expect("USAGE exists");
    let end = start + SOURCE[start..].find("\";").expect("USAGE ends");
    &SOURCE[end..]
}

/// True when `word` stands in `text` as a whole word: `--trust` does not count as named by `--trust-file`.
fn has_word(text: &str, word: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-';
    text.match_indices(word).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(part) && !text[at + word.len()..].chars().next().is_some_and(part)
    })
}

#[test]
fn every_option_the_program_reads_is_in_the_help_text() {
    let help = help();
    let options: BTreeSet<&str> = code()
        .split('"')
        .filter(|w| w.len() > 3 && w.starts_with("--"))
        .filter(|w| {
            w[2..]
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        .collect();
    assert!(
        options.len() > 100,
        "the search found only {} options; did the code change shape?",
        options.len()
    );
    // `--help` prints this text and needs no line of its own.
    let missing: Vec<_> = options
        .into_iter()
        .filter(|o| *o != "--help" && !has_word(&help, o))
        .collect();
    assert!(missing.is_empty(), "options missing from the help text: {missing:?}");
}

#[test]
fn every_command_is_in_the_help_text() {
    let help = help();
    // The commands are the arms of the one `match` in `fn run`, at eight spaces.
    let run = &code()[code().find("\nfn run(").expect("fn run exists")..];
    let run = &run[..run.find("\n}\n").expect("fn run ends")];
    let commands: BTreeSet<&str> = run
        .lines()
        .filter_map(|l| l.strip_prefix("        Some(\""))
        .filter_map(|l| l.split('"').next())
        .collect();
    assert!(
        commands.len() > 30,
        "the search found only {} commands; did the code change shape?",
        commands.len()
    );
    let missing: Vec<_> = commands
        .into_iter()
        .filter(|c| !help.contains(&format!("nxdb {c}")))
        .collect();
    assert!(missing.is_empty(), "commands missing from the help text: {missing:?}");
}

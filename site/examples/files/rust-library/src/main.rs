//! Ask a NEXUS Database store from Rust.
//!
//! File:    site/examples/files/rust-library/src/main.rs (example of the documentation site)
//! Purpose: Opens a store that exists, asks one question and prints the text that was found, with
//!          the source of each piece. It does what `nxdb compose` does, inside your own program.
//! Usage:   ask-store STORE_FOLDER "your question"
//! Inputs:  the command line (your own); the store folder (NOT trusted: it can hold text and
//!          files that someone else made).
//! Outputs: text on the screen. Exit code 0 = answer, 1 = failed, 2 = wrong use.
//! Trust boundary: the files of the store. The library compares every block with its hash before
//!          any text is used, and refuses a block that does not fit (CWE-345, NIST SI-7).
//! Security controls:
//!   - CWE-20 / CWE-400: the library checks the settings and the length of the question; the
//!     budget limits how much text comes back.
//!   - CWE-150: text and source names are cleaned of control characters before printing.
//!   - OWASP LLM01: `render` marks the text as data and breaks up markers of chat templates.
//!   - No network and no `unsafe` code in this program.
//! Dependencies: the `nxdb` library and the Rust standard library.

// SECURITY: the compiler refuses `unsafe` code in this file (memory safety, CWE-119).
#![forbid(unsafe_code)]

use nxdb::compose::{compose, neutralise, render, ComposeCfg};
use nxdb::store::{Store, DEFAULT_SKETCH_RAM_MB};
use std::path::Path;
use std::process::ExitCode;

/// Opens the store in `folder`, asks `question` and prints the answer.
///
/// Errors: one line of text when the folder is not a store, a file of the store is damaged, or
/// the question is too long.
fn ask(folder: &Path, question: &str) -> Result<(), String> {
    // Opening reads the router file and the sketches, not your texts. Keep the opened store when
    // you have more than one question.
    let store = Store::open(folder, DEFAULT_SKETCH_RAM_MB)?;

    // Everything that is not named here keeps its default. A token is about four characters.
    let settings = ComposeCfg {
        budget_tokens: 200,
        max_chunks: 4,
        ..ComposeCfg::default()
    };
    // SECURITY: `compose` checks the settings and the question before it reads (CWE-20, CWE-400).
    let answer = compose(&store, question, &settings)?;

    // `render` gives the text in a form you can hand to a model.
    println!("{}", render(&answer));

    // The same pieces one by one, for a program that wants to show or check the sources.
    for piece in &answer.chunks {
        // SECURITY: topic and source names can come from someone else, so they are cleaned (CWE-150).
        let name = piece.cite.as_deref().unwrap_or("no name given");
        println!("source: {} ({})", neutralise(&piece.source), neutralise(name));
        println!(
            "  about {} tokens, root hash of its file {}",
            piece.tokens, piece.partition_root
        );
    }
    // A damaged file is left out, not shown. Say so, because the answer may lack something.
    if answer.partitions_unreadable > 0 {
        eprintln!(
            "warning: {} file(s) of the store could not be read",
            answer.partitions_unreadable
        );
    }
    Ok(())
}

/// Reads the command line and turns the outcome into an exit code.
fn main() -> ExitCode {
    // `args_os` takes any folder name, also one that is not valid Unicode.
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let [folder, question] = args.as_slice() else {
        eprintln!("usage: ask-store STORE_FOLDER \"your question\"");
        return ExitCode::from(2);
    };
    let Some(question) = question.to_str() else {
        eprintln!("ask-store: the question is not valid text");
        return ExitCode::from(2);
    };
    match ask(Path::new(folder), question) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            // SECURITY: a reason can name a file of the store, so it is cleaned as well (CWE-150).
            eprintln!("ask-store: {}", neutralise(&reason));
            ExitCode::from(1)
        }
    }
}

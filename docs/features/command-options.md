# Command options are checked before a command starts

## 1. Overview

Each `nxdb` command looks up the options it knows by name. A word that no command looks for was therefore skipped without
a message until 2026-12-22. A mistyped option was lost: `--enforce-waer` ran the job without the write budget, and
`--trust-flie` checked a snapshot without the keys. The command still said that it was done.

Now the whole line is compared with a table before anything is read or written. A line that is not fully understood stops
the command with exit code 2.

## 2. How it works

```mermaid
flowchart LR
  L[words of the command line] --> H{--help or -h?}
  H -- yes --> U[print the help, exit 0]
  H -- no --> T{table: which command, which options}
  T -- understood --> C[the command runs]
  T -- not understood --> E[one sentence and the help of this command on stderr, exit 2]
```

The table is `COMMANDS` in `crates/nxdb/src/cli_options.rs`. One entry holds a command's name, how many words (files,
folders, texts) it takes before its options, and its options:

| Written in the table | Meaning |
|---|---|
| `--full` | a switch, no value |
| `--bind=` | one value, once, not blank |
| `--label~` | one text, once, may be blank |
| `--trust=*` | one value, may be given again |
| `--seg=3*` | three words, may be given again |

Some options do nothing on their own. They are refused without their partner: `--enforce-wear` needs `--wear-ledger`,
and `--server-name` needs `--tls-ca`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A safety option is lost because of a typing error | unknown option, missing value, second value and word too many are errors before the command starts | CWE-636, CWE-233, NIST SI-10 |
| A new option is added to a command but not to the table or the help | tests compare the table with `nxdb help` in both directions, and `tests/help_text.rs` compares the help with the options the program reads | CWE-1059 |
| A secret is repeated in an error message | the value after `=` is never shown | CWE-532, CWE-209 |
| A pasted line forges a second message | words are cut to 80 characters and control characters are escaped | CWE-117, CWE-150 |

The check reads no file and opens no connection.

## 4. How to use it

Nothing has to be switched on. A mistyped option looks like this:

```text
$ nxdb store query ./store "blue whale" --limt 3
nxdb: this command has no option --limt
usage:
  nxdb store query <store-dir> <text> [--k N] [--max-sketch N] [--limit N] ...
  (all commands: nxdb help)
```

In scripts, test the exit code: `0` done, `1` the command ran and failed, `2` the line was not understood and nothing
was done.

To add an option to a command, add it to the command's entry in `COMMANDS` and to its lines in the help text (`USAGE` in
`bin/nxdb.rs`), then run `cargo test --locked -p nxdb --test cli_options --test help_text`.

## 5. Dependencies

None. The check uses the Rust standard library only.

## 6. Limitations and known risks

* The table knows names, not ranges. A number that is too large or a file that does not exist is still reported by the
  command itself.
* A text that begins with `--` and has no space in it is read as an option. Give it with other words around it, or through
  a file or standard input where the command takes one.
* Files, folders and texts come before the options. A line with an option in front was not understood before either, but it
  gave another message.

## 7. Troubleshooting

| Message | Cause | What to do |
|---|---|---|
| `this command has no option --x` | mistyped, or an option of another command | compare with the lines below the message |
| `--x needs a value` | nothing, an empty value or another option follows; often a variable that is not set | give the value |
| `write --x and its value as two words` | `--x=value` | write `--x value` |
| `--x can be given only once` | given twice | keep one; for keys use a file |
| `--x does nothing without --y` | the partner is missing | add `--y` or leave out `--x` |
| `unexpected argument ...` | a word too many, or a text without quotes | put texts with spaces in quotes and options last |

## 8. Tests

`crates/nxdb/tests/cli_options.rs`: every command refuses an option it does not have, the table and the help agree in both
directions, and safety options are never lost. Unit tests in `cli_options.rs` cover each rule.

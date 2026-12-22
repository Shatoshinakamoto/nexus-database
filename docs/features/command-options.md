# Command options are checked before a command starts

## 1. Overview

Each `nxdb` command looks up the options it knows by name. A word that no command looks for was therefore skipped without
a message until 2026-12-22. A mistyped option was lost: `--enforce-waer` ran the job without the write budget, and
`nxdb serve` with `--tenant` instead of `--tenants` started without the tenants. The command still said that it was done.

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

Some options do nothing on their own. These are refused without their partner (`NEEDS` in the same file):

| Option | Needs |
|---|---|
| `--enforce-wear` | `--wear-ledger` |
| `--server-name` | `--tls-ca` |
| `safeguards ... --label` | `--sign` |
| `body saga record ... --comp-target`, `--comp-payload` | `--comp-kind` |
| `serve ... --warn-k` | `--packs` or `--embodied` |

`notebook prompt` and `notebook check` take a question or `--overview`, not both.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A safety option is lost because of a typing error | unknown option, missing value, second value and word too many are errors before the command starts | CWE-636, CWE-233, NIST SI-10 |
| A new option is added to a command but not to the table or the help | tests compare the table with `nxdb help` in both directions, and `tests/help_text.rs` compares the help with the options the program reads | CWE-1059 |
| A secret is repeated in an error message | a message names options only: what follows a `=` is cut, and of a word too many it tells the position, not the word | CWE-532, CWE-209 |
| A pasted line forges a second message | names are cut to 80 characters and control characters are escaped | CWE-117, CWE-150 |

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

In scripts, test the exit code: `0` done, `1` the command ran and failed, `2` the line was refused. A line that this check
refuses has done nothing. A value that only the command itself can judge, such as a number that is out of range, is
reported with `2` as well.

To add an option to a command, add it to the command's entry in `COMMANDS` and to its lines in the help text (`USAGE` in
`bin/nxdb.rs`), then run `cargo test --locked -p nxdb --test cli_options --test help_text`.

## 5. Dependencies

None. The check uses the Rust standard library only.

## 6. Limitations and known risks

* The table knows names, not ranges. A number that is too large or a file that does not exist is still reported by the
  command itself.
* A text that begins with `--` and a letter and has no space in it is read as an option. Give it with other words around
  it, or through a file or standard input where the command takes one. Dashes alone, such as `---`, are a text.
* Files, folders and texts come before the options. A line with an option in front failed before with another message, or
  a command that takes a text used the option's name as the text.
* Only the pairs in section 2 are checked. Another option can still have no effect in a certain case, for example
  `--sketch-ram-mb` with `store teach`, `forget`, `research-remember` and `import`; the page of the command says so.

## 7. Troubleshooting

| Message | Cause | What to do |
|---|---|---|
| `this command has no option --x` | mistyped, or an option of another command | compare with the lines below the message |
| `--x needs a value` | nothing, an empty value or another option follows; often a variable that is not set | give the value |
| `write --x and its value as two words` | `--x=value` | write `--x value` |
| `--x is a switch` | `--x=true` | write `--x` alone, or leave it out |
| `--x can be given only once` | given twice | keep one; for keys use a file |
| `--x does nothing without --y` | the partner is missing | add `--y` or leave out `--x` |
| `word N after nxdb is one too many` | a word too many, or a text without quotes; the word is not shown, because it may be a password | put texts with spaces in quotes and options last |
| `give a question or --overview, not both` | both were given | keep the one you want |

## 8. Tests

`crates/nxdb/tests/cli_options.rs`: every command refuses an option it does not have, the table and the help agree in both
directions, and safety options are never lost. Unit tests in `cli_options.rs` cover each rule.

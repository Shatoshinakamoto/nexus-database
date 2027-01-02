# `.gitattributes`

Tells git how to write the files of this repository to disk. It lies in the top folder; git reads it on checkout, on commit
and for `git diff`. Nothing in `nxdb` reads it.

## Why

Git for Windows often writes text files with a carriage return before each line feed (`core.autocrlf`). Some tests compile a
source file, a sheet or an expected answer into the program and compare it byte by byte, so they failed on a Windows
computer only (found on 2026-12-26). With this file every checkout has the same bytes.

## Entries

All were added on 2026-12-26 for the test run on Windows.

| Entry | What it does | Security effect |
|---|---|---|
| `* text=auto eol=lf` | git decides by content what is text, and writes text with line feeds on every system | a source file has the same digest on every computer (NIST SP 800-53 SI-7) |
| `*.parquet binary`, `*.nxdbp binary` | sample tables and partitions are never converted | their checksums stay valid |
| `*.png binary`, `*.ico binary` | pictures of the site are never converted | none |

The order counts: a later line wins over an earlier one.

## How to change it

- Add a `binary` line for each new kind of file whose bytes are checked. Check with `git ls-files --eol`: the first column of
  such a file is `i/-text`.
- A checkout made before this file keeps its line ends. In a checkout **without changes of your own**, write the files again:
  `git rm --cached -r -q . && git reset --hard`. The second command drops uncommitted changes, so commit them first.

## Risk of a wrong entry

A `binary` file that is marked as text can be damaged on checkout. The tests that read the sample tables fail then.

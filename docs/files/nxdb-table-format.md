# Table files (`nxdb-table-v1`)

A table file is a [partition file](nxdb-partition-format.md) that holds a calculated sheet. `nxdb import --nxs` writes it, every
command that takes a sheet reads it, and nxdb writes one next to each view as its copy (`NAME.nxs.cache.nxdbp`, safe to
delete).

| Segment | Kind | Content |
|---|---|---|
| `table/frame` | meta | JSON list: the sheet's text around the rows (`{"text": ...}`) and where the rows of sheet *n* belong (`{"rows": n}`) |
| `table/columns` | meta | JSON per sheet: number of rows and how each column is packed (`{"dec": scale}`, `"text"` or `"calc"`) |
| `table/s0/c0/dec` | table | Numbers of one column: signed 64-bit, little endian, times 10^-scale; the smallest value means "empty" |
| `table/s0/c0/ends`, `table/s0/c0/text` | table | Text cells: the end of each cell as unsigned 64-bit, then all text (UTF-8) |
| `table/s0/c0/value` | table | Stored results of a column formula, with unit and uncertainty |
| `table/single` | table | Stored results of constants and of single formula cells |

Attributes: `table_format` = `nxdb-table-v1`. The copy of a view also has `source`: JSON with the SHA-256 of the view, name, size,
change time and SHA-256 of each row file, and the drift found.

**Security:** each chunk has a hash, and a reader checks counts and lengths against each other before it uses them (CWE-20,
CWE-125, CWE-400). A person with write access can make a valid file with wrong results: `nxdb table check` calculates them again.
To prove who made a file, sign it (`nxdb sign`). A file with another `table_format` is refused.

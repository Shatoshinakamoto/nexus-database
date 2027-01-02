# `scripts/bench/nxdb_tables.py` and `scripts/bench/make_table_fixtures.py`

## `nxdb_tables.py`

Measures the table commands: stored against calculated again, first against second open of a view, and answers with units.

```
python3 -I scripts/bench/nxdb_tables.py --nxdb PROGRAM [--rows N] [--questions N] [--model FILE.gguf] [--only PART]
```

| Option | Type | Default | What it does |
|---|---|---|---|
| `--nxdb PROGRAM` | path | required | The nxdb program; use a release build |
| `--rows N` | 1 to 10,000,000 | 1,000,000 | Rows of the CSV file |
| `--questions N` | 1 to 400 | 100 | Questions about one number each |
| `--model FILE.gguf` | path | none | A chat model that answers the questions (needs `llama-cpp-python`) |
| `--only PART` | `stored`, `views`, `numbers` | all | Run one part |

Output: one JSON object. Exit codes: 0 ok, 1 a command failed, 2 wrong options. Privileges: none. It writes only into a private
temporary folder (about 300 MB with a million rows) and removes it. It starts nxdb without a shell (CWE-78) and uses no network.
Load only model files that you trust: `llama-cpp-python` reads them with native code.

```sh
python3 -I scripts/bench/nxdb_tables.py --nxdb target/release/nxdb --only stored
python3 -I scripts/bench/nxdb_tables.py --nxdb target/release/nxdb --only numbers --questions 40 --model qwen2.5-1.5b-instruct-q4_k_m.gguf
```

## `make_table_fixtures.py`

Writes the Parquet files of the tests with Arrow, and the expected rows from the same values. Needed only to add a case.

```
python3 -I scripts/bench/make_table_fixtures.py crates/nxdb/tests/data/table
```

One argument: an existing folder. It replaces its own seven files there. It needs `pyarrow` 27.0.0 in a throw-away virtual
environment; pyarrow is a test tool and is never shipped. Exit codes: 0 ok, 2 no such folder.

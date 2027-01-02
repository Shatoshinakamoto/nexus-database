# `scripts/bench/nxdb77_paraphrase_study.py` (NXDB-77)

**Purpose:** measures how often a stored teacher answer is found when the question is reworded, and how often a wrong
stored answer comes back instead. The result (a wrong page at every setting that still finds reworded questions) is why
stored answers are only used for exact repeats: [research/nxdb77-paraphrase-hits.md](../research/nxdb77-paraphrase-hits.md).

**Synopsis:**

```text
python3 -I -B scripts/bench/nxdb77_paraphrase_study.py [--nxdb PATH] [--data FILE] [--out FILE]
```

**Privileges:** normal user. It runs the given `nxdb` binary with argument lists (no shell), uses no network, and writes
only into a fresh temporary folder (removed at the end) and to `--out`.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--nxdb PATH` | file | `target/release/nxdb.exe` | the binary; on Linux and macOS give `target/release/nxdb` |
| `--data FILE` | JSON | `docs/research/data/nxdb77/paraphrases.json` | stored answers and the questions about them |
| `--out FILE` | path | stdout | writes the JSON result there; the file must not exist |

Output: for each setting (`store query --variants`, `compose --min-overlap` and both together) the exact repeats found, the
reworded questions found, and the wrong pages. Exit codes: 0 when it ran, 1 with a Python error otherwise.

```sh
python3 -I -B scripts/bench/nxdb77_paraphrase_study.py --nxdb target/release/nxdb --out /tmp/nxdb77.json
```

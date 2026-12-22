# `scripts/bench/nxdb54_notebook_vs_catdb.py` (NXDB-54, NXDB-91)

**Purpose:** runs `nxdb notebook prompt | check` and `nexus-catdb notebook ask` on the same passages and questions
with one deterministic mock model, and counts where the two agree: shown passages, refusals and every sentence's
citation. Results: [research/nxdb54-notebook-roles.md](../research/nxdb54-notebook-roles.md) and
[research/nxdb91-notebook-retrieval.md](../research/nxdb91-notebook-retrieval.md).

**Synopsis:**

```text
python3 -I -B scripts/bench/nxdb54_notebook_vs_catdb.py --nxdb PATH --catdb PATH --docs FILE.md [FILE.md ...]
        [--questions-per-doc 10] [--seed 54] [--out NEW-FILE.json]
```

**Privileges:** normal user. It runs the two binaries, starts a mock model server on 127.0.0.1 (a free port, one
path), and writes inside a fresh temporary folder and to `--out`. No outside network.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb PATH` | path | required | an `nxdb` binary | The NXDB side |
| `--catdb PATH` | path | required | a `nexus-catdb` binary (nexus-engine) | The catdb side |
| `--docs FILE ...` | paths | required | Markdown files | Each file becomes one topic; its prose paragraphs of at least 80 characters become passages (headings dropped, tables and code blocks skipped, at most 40 per file) |
| `--questions-per-doc N` | int | 10 | 1 or more | Questions per file: the four longest words of a random paragraph |
| `--seed S` | int | 54 | any | Seed of the question choice (`random.Random`; not security relevant) |
| `--out FILE` | path | none | must not exist | Also writes the JSON there |

No flag is dangerous.

## Output

One JSON object on stdout: `questions`, `passages`, `topics`, `long_passages` (paragraphs over 1,000 characters),
`same_shown` (the same shown text in the same order), `same_passages` (the same paragraphs in the same order,
whatever part of each is shown), `same_refused`, `same_citations`, per tool `supported_cited`, `made_up_cited` and
`refused`, `ask_ms_p50` per tool, `store_bytes` per tool, and up to eight `diffs`. The work folder is printed on
stderr and is not removed.

The mock model answers with the first sentence of passage S1 (true, so it should be cited) plus one made-up
sentence (it must not be cited). Three off-topic questions check the refusals.

**Exit codes:** 0 done; 1 a tool call failed (one line on stderr with the tool's last output); 2 bad arguments.

**Environment variables:** none read by the script. `nexus-catdb` reaches the mock model only on loopback.

## Security

- The mock server binds 127.0.0.1 only and answers one path; request bodies are capped at 4 MiB (CWE-400).
- Both tools are called with argument lists and no shell (CWE-78); questions and answers are single arguments or
  new files in the work folder.
- `--out` never overwrites an existing file (CWE-73). Standard library only.

## Examples

```bash
# The NXDB-91 run: 26 body feature pages, both tools
python3 -I -B scripts/bench/nxdb54_notebook_vs_catdb.py --nxdb target/debug/nxdb \
    --catdb ../nexus-engine/target/release/nexus-catdb --docs docs/features/body-*.md --out /tmp/parity.json

# Fewer questions, another seed
python3 -I -B scripts/bench/nxdb54_notebook_vs_catdb.py --nxdb target/release/nxdb --catdb /opt/nexus/bin/nexus-catdb \
    --docs docs/features/body.md docs/features/body-skills.md --questions-per-doc 5 --seed 7
```

## Troubleshooting

- `same_shown` lower than `same_passages`: expected since NXDB-91 when `long_passages` is above 0. Both tools show
  a chosen part of a passage over 1,000 characters, and NXDB chooses it with three rules of its own.
- `same_passages` below `questions`: the two tools rank differently. Build both from current main; the NXDB port
  was one catdb change behind on 2026-12-19 and two behind on 2026-12-22.
- Timings: compare only builds of the same profile (two release builds).

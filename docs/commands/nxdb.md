# `nxdb` command

**Purpose:** inspect storage, plan partition placement, compute physics bounds, and check/evaluate guard files for
the NXDB architecture. **Synopsis:** `nxdb <detect|probe|plan|bound|guards> ...`. **Privileges:** normal user. It
only reads files; no root needed (O_DIRECT works without root). Build: `cargo build --release` -> `target/release/nxdb`.

## Subcommands and flags

| Command | Arguments / flags | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| `detect <path>` | path | path | required | existing path | Prints `{profile, fs_traits}`: the DeviceProfile (class, typical figures, filesystem type) of the drive holding `path` and that filesystem's traits |
| `probe <file>` | file | path | required | existing file >= 4 KiB | Bounded read probe, prints `{profile, probe}` |
| | `--max-mb N` | int | 256 | clamped 1..16,384 | Sequential bytes cap (MiB) |
| | `--max-reads N` | int | 512 | clamped 1..100,000 | Random 4 KiB reads cap |
| | `--max-secs N` | int | 10 | clamped 1..600 | Wall-clock cap |
| `plan <input.json>` | file | path | required | <= 64 MiB, see files/placement-input.md | Prints the PlacementPlan |
| `bound` | `--model X` | preset or JSON file | required | `deepseek-v3`, `twil-8b`, or a ModelShape file | Model shape |
| | `--machine X` | preset or JSON file | required | `low-end-laptop`, `desktop-5900x`, `gpu-24gb`, or a Machine file | Hardware |
| | `--bpp F` | float | 0.5625 | > 0 | Stored bytes per parameter (presets only) |
| | `--hit F` | float | uniform | 0..1 | Measured expert cache hit rate |
| | `--tokens N` | float | none | > 0 | Also print best-case seconds for N tokens |
| | `--tokens-per-pass K` | float | 1 | 1..64 | Tokens served by one read of the weights: concurrent batch size, mean accepted speculative length, or diffusion-LM tokens per step. Divides always-resident weight reads only; compute and MoE expert reads are not divided. Output `best_case_tokens_per_s` is then the aggregate over all K streams |
| `guards check <guards.json>` | file | path | required | files/guards-json.md | Loads the file over the built-in locked guard, prints ids, lock, state |
| `guards eval <guards.json> <input.json>` | files | paths | required | GuardInput JSON | Prints one decision per guard that is on |

**Security implications:** `probe` with large caps reads a lot from one drive; keep the defaults on drives in use and
on HDDs. No flag disables a guard check; the locked `child-safety` guard cannot be removed by any input.

**Environment variables:** none. **Exit codes:** 0 ok; 1 runtime error (bad file, invalid input, probe I/O error);
2 usage error. **Output:** pretty JSON on stdout; one-line `nxdb: ...` errors on stderr.

## Examples

```sh
# basic
nxdb detect /home/user/models
# common: measure a drive gently, then plan
nxdb probe /data/big.bin --max-mb 128 --max-reads 256 --max-secs 5
nxdb plan examples/placement-sample.json
# advanced: physics bound with a measured expert hit rate and a 32k-token budget
nxdb bound --model deepseek-v3 --machine desktop-5900x --hit 0.9 --tokens 32768
# four concurrent agents sharing one TwIL-8B on the laptop preset: compute-bound, aggregate 8.5 tok/s
nxdb bound --model twil-8b --machine low-end-laptop --tokens-per-pass 4
nxdb bound --model twil-8b --machine gpu-24gb --bpp 2.0
nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json
```

// =============================================================================
// File: crates/nxdb/src/bin/nxdb.rs
// Purpose: `nxdb` command line: detect / probe storage, plan tier placement,
//          compute physics bounds, check and evaluate guard files.
//          See docs/commands/nxdb.md for every flag.
// Inputs:  argv (operator), JSON files named on the command line.
// Outputs: JSON on stdout; one-line errors on stderr; exit 0 ok, 1 runtime
//          error, 2 usage error.
// Security controls:
//   - No shell, no network, read-only file access (NIST AC-6).
//   - JSON inputs capped at 64 MiB before parsing (CWE-400).
//   - Errors are one line without internals or backtraces (CWE-209).
// Dependencies: nxdb library, serde_json.
// =============================================================================

use nxdb::{feasibility, guards, placement, storage};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

const MAX_JSON: u64 = 64 << 20;

const USAGE: &str = "usage:
  nxdb detect <path>
  nxdb probe <existing-file> [--max-mb N] [--max-reads N] [--max-secs N]
  nxdb plan <placement-input.json>
  nxdb bound --model <deepseek-v3|twil-8b|file.json> --machine <low-end-laptop|desktop-5900x|gpu-24gb|file.json>
             [--bpp BYTES_PER_PARAM] [--hit 0..1] [--tokens N] [--tokens-per-pass 1..64]
  nxdb guards check <guards.json>
  nxdb guards eval <guards.json> <guard-input.json>";

/// Reads a JSON file with a size cap. SECURITY: cap before reading (CWE-400).
fn read_json_file(p: &str) -> Result<String, String> {
    let meta = std::fs::metadata(p).map_err(|_| format!("cannot read {p}"))?;
    if meta.len() > MAX_JSON {
        return Err(format!("{p} is larger than 64 MiB"));
    }
    std::fs::read_to_string(p).map_err(|_| format!("cannot read {p}"))
}

/// Returns the value after `--name`, if present.
fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
}

fn num<T: std::str::FromStr>(args: &[String], name: &str) -> Result<Option<T>, String> {
    match flag(args, name) {
        None => Ok(None),
        Some(v) => v.parse::<T>().map(Some).map_err(|_| format!("{name} needs a number")),
    }
}

fn print<T: serde::Serialize>(v: &T) -> Result<(), String> {
    println!("{}", serde_json::to_string_pretty(v).map_err(|e| e.to_string())?);
    Ok(())
}

fn run(args: &[String]) -> Result<(), (u8, String)> {
    let usage = |m: &str| (2u8, format!("{m}\n{USAGE}"));
    let rt = |m: String| (1u8, m);
    match args.first().map(|s| s.as_str()) {
        Some("detect") => {
            let p = args.get(1).ok_or_else(|| usage("detect needs a path"))?;
            let prof = storage::detect_class(Path::new(p));
            let traits = prof.fs_type.as_deref().map(storage::fs_traits);
            print(&serde_json::json!({ "profile": prof, "fs_traits": traits })).map_err(rt)
        }
        Some("probe") => {
            let p = args.get(1).ok_or_else(|| usage("probe needs a file"))?;
            let mut lim = storage::ProbeLimits::default();
            // Bounds on operator flags keep the probe gentle on the drive.
            if let Some(mb) = num::<u64>(args, "--max-mb").map_err(|e| usage(&e))? {
                lim.max_seq_bytes = mb.clamp(1, 16_384) * 1024 * 1024;
            }
            if let Some(n) = num::<u32>(args, "--max-reads").map_err(|e| usage(&e))? {
                lim.max_random_reads = n.clamp(1, 100_000);
            }
            if let Some(s) = num::<u64>(args, "--max-secs").map_err(|e| usage(&e))? {
                lim.max_time = Duration::from_secs(s.clamp(1, 600));
            }
            let base = storage::detect_class(Path::new(p));
            let r = storage::probe_reads(Path::new(p), lim).map_err(|e| rt(format!("probe failed: {e}")))?;
            let prof = storage::profile_from_probe(base, &r);
            print(&serde_json::json!({ "profile": prof, "probe": r })).map_err(rt)
        }
        Some("plan") => {
            let p = args.get(1).ok_or_else(|| usage("plan needs an input file"))?;
            let input: placement::PlacementInput =
                serde_json::from_str(&read_json_file(p).map_err(rt)?).map_err(|e| rt(format!("invalid input: {e}")))?;
            let plan = placement::plan(&input).map_err(|e| rt(e.to_string()))?;
            print(&plan).map_err(rt)
        }
        Some("bound") => {
            let bpp = num::<f64>(args, "--bpp").map_err(|e| usage(&e))?.unwrap_or(0.5625);
            let m = flag(args, "--model").ok_or_else(|| usage("bound needs --model"))?;
            let model = match feasibility::model_preset(m, bpp) {
                Some(x) => x,
                None => serde_json::from_str(&read_json_file(m).map_err(rt)?)
                    .map_err(|e| rt(format!("invalid model: {e}")))?,
            };
            let h = flag(args, "--machine").ok_or_else(|| usage("bound needs --machine"))?;
            let hw = match feasibility::machine_preset(h) {
                Some(x) => x,
                None => serde_json::from_str(&read_json_file(h).map_err(rt)?)
                    .map_err(|e| rt(format!("invalid machine: {e}")))?,
            };
            let cache = match num::<f64>(args, "--hit").map_err(|e| usage(&e))? {
                Some(x) => feasibility::CacheModel::Measured(x),
                None => feasibility::CacheModel::Uniform,
            };
            // --tokens-per-pass: batch size / accepted speculative length /
            // diffusion-LM tokens per step; range-checked inside bound_with.
            let tpp = num::<f64>(args, "--tokens-per-pass")
                .map_err(|e| usage(&e))?
                .unwrap_or(1.0);
            if !(tpp.is_finite() && (1.0..=feasibility::MAX_TOKENS_PER_PASS).contains(&tpp)) {
                return Err(usage("--tokens-per-pass must be within 1..=64"));
            }
            let b = feasibility::bound_with(&model, &hw, cache, tpp).map_err(rt)?;
            match num::<f64>(args, "--tokens").map_err(|e| usage(&e))? {
                Some(t) if t.is_finite() && t > 0.0 => print(&serde_json::json!({
                    "bound": b,
                    "tokens": t,
                    "best_case_seconds_for_tokens": t * b.best_case_s_per_token,
                }))
                .map_err(rt),
                Some(_) => Err(usage("--tokens must be > 0")),
                None => print(&b).map_err(rt),
            }
        }
        Some("guards") => {
            let sub = args.get(1).map(|s| s.as_str());
            let file = args.get(2).ok_or_else(|| usage("guards needs a guards.json"))?;
            let mut reg = guards::Registry::new();
            let n = reg.load_json(&read_json_file(file).map_err(rt)?).map_err(rt)?;
            match sub {
                Some("check") => {
                    let list: Vec<_> = reg
                        .list()
                        .into_iter()
                        .map(|(g, on)| serde_json::json!({"id": g.id, "lock": g.lock, "on": on}))
                        .collect();
                    print(&serde_json::json!({"loaded": n, "guards": list})).map_err(rt)
                }
                Some("eval") => {
                    let ip = args.get(3).ok_or_else(|| usage("guards eval needs an input file"))?;
                    let input: guards::GuardInput = serde_json::from_str(&read_json_file(ip).map_err(rt)?)
                        .map_err(|e| rt(format!("invalid input: {e}")))?;
                    print(&reg.evaluate(&input)).map_err(rt)
                }
                _ => Err(usage("guards needs check or eval")),
            }
        }
        _ => Err(usage("unknown command")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            // SECURITY: one-line message, no internals (CWE-209).
            eprintln!("nxdb: {msg}");
            ExitCode::from(code)
        }
    }
}

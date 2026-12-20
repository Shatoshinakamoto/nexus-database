// =============================================================================
// File: crates/nxdb/examples/serve_bench.rs
// Purpose: NXDB-64b benchmark: what NXDB's HTTPS API (owner decision O-1) costs against an in-process query and
//          against plain HTTP on loopback, and what the shared opened store gains over opening the store per request
//          (the server before NXDB-64b). Every mode answers the same queries; answers are compared with the
//          in-process answers and any difference is counted.
// Inputs:  a store folder and a queries JSONL file (`{query, ...}` lines; operator files); optional `--addr` of an
//          already running plain-HTTP server (to measure an older build) and its token from NXDB_BENCH_TOKEN.
// Outputs: one JSON report on stdout (timings, request counts, answer differences; never document text).
// Security: test-only tool. The TLS mode uses a throwaway self-signed certificate written to a new temporary
//          folder and removed at the end; the client verifies it like any other (no insecure mode). Servers bind to
//          127.0.0.1 only.
// Dependencies: nxdb (library), rcgen (dev-dependency, test certificates), serde_json.
// Usage: cargo run --release --example serve_bench -- <store> <queries.jsonl> [--n 500] [--clients 1,8]
//        [--addr 127.0.0.1:PORT]   (client-only run against an existing plain-HTTP server)
// =============================================================================

use nxdb::serve::{self, NxdbClient, Role, ServeConfig, TokenPolicy};
use nxdb::store::Store;
use std::io::BufRead;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

const LIMIT: usize = 5;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

/// Runs `n` queries split over `clients` threads with `call`; returns (wall s, per-call ms, answers in query order).
fn run<F>(queries: &[String], clients: usize, call: F) -> (f64, Vec<f64>, Vec<Vec<String>>)
where
    F: Fn(&str) -> Vec<String> + Sync,
{
    let t0 = Instant::now();
    let mut out: Vec<(usize, f64, Vec<String>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..clients)
            .map(|c| {
                let call = &call;
                s.spawn(move || {
                    let mut r = Vec::new();
                    for (i, q) in queries.iter().enumerate().skip(c).step_by(clients) {
                        let t = Instant::now();
                        let a = call(q);
                        r.push((i, t.elapsed().as_secs_f64() * 1e3, a));
                    }
                    r
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let wall = t0.elapsed().as_secs_f64();
    out.sort_by_key(|x| x.0);
    let ms = out.iter().map(|x| x.1).collect();
    (wall, ms, out.into_iter().map(|x| x.2).collect())
}

fn hits(v: &serde_json::Value) -> Vec<String> {
    v["hits"]
        .as_array()
        .map(|a| a.iter().filter_map(|h| h.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn report(name: &str, clients: usize, r: (f64, Vec<f64>, Vec<Vec<String>>), want: &[Vec<String>]) -> serde_json::Value {
    let (wall, mut ms, ans) = r;
    let diffs = ans.iter().zip(want).filter(|(a, b)| a != b).count();
    let n = ms.len();
    serde_json::json!({
        "mode": name, "clients": clients, "queries": n,
        "p50_ms": pct(&mut ms, 0.5), "p95_ms": pct(&mut ms, 0.95),
        "queries_per_s": n as f64 / wall, "answer_differences": diffs,
    })
}

fn start(cfg: ServeConfig) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<Result<(), String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    (a, stop, std::thread::spawn(move || serve::run_server(l, cfg, s)))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let store_dir = PathBuf::from(&args[0]);
    let qfile = Path::new(&args[1]);
    let n: usize = arg(&args, "--n").and_then(|v| v.parse().ok()).unwrap_or(500);
    let clients: Vec<usize> = arg(&args, "--clients")
        .unwrap_or_else(|| "1,8".into())
        .split(',')
        .filter_map(|c| c.parse().ok())
        .collect();
    let queries: Vec<String> = std::io::BufReader::new(std::fs::File::open(qfile).unwrap())
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(&l).ok())
        .filter_map(|v| v["query"].as_str().map(String::from))
        .take(n)
        .collect();

    // Ground truth: in-process answers from one opened store (what the server must reproduce).
    let store = Store::open(&store_dir, 64).unwrap();
    let local = |q: &str| {
        store
            .query(q, 16, 4, LIMIT, true)
            .matches
            .into_iter()
            .map(|m| m.snippet)
            .collect::<Vec<_>>()
    };
    let want: Vec<Vec<String>> = queries.iter().map(|q| local(q)).collect();
    let mut rows = Vec::new();

    if let Some(addr) = arg(&args, "--addr") {
        // Client-only: an existing plain-HTTP server (for example the build before NXDB-64b).
        let tok = std::env::var("NXDB_BENCH_TOKEN").expect("NXDB_BENCH_TOKEN");
        let cli = NxdbClient::new(addr.parse().unwrap(), tok);
        for &c in &clients {
            rows.push(report(
                "external_http",
                c,
                run(&queries, c, |q| hits(&cli.query(q, LIMIT).unwrap())),
                &want,
            ));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "rows": rows })).unwrap()
        );
        return;
    }

    let one_shot = |q: &str| {
        let s = Store::open(&store_dir, 64).unwrap();
        s.query(q, 16, 4, LIMIT, true)
            .matches
            .into_iter()
            .map(|m| m.snippet)
            .collect::<Vec<_>>()
    };
    let tok = "bench-token".to_string();
    let policy = || {
        vec![TokenPolicy {
            token: tok.clone(),
            role: Role::Reader,
            max_rpm: usize::MAX,
        }]
    };

    // Throwaway self-signed certificate for the TLS mode.
    let tmp = std::env::temp_dir().join(format!("nxdb-serve-bench-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (tmp.join("cert.pem"), tmp.join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();

    let (pa, pstop, ph) = start(ServeConfig {
        root: store_dir.clone(),
        tokens: policy(),
        max_conns: 256,
        ..Default::default()
    });
    let tls_cfg = serve::tls_server_config(&cert, &key).unwrap();
    let (ta, tstop, th) = start(ServeConfig {
        root: store_dir.clone(),
        tokens: policy(),
        tls: Some(tls_cfg),
        max_conns: 256,
        ..Default::default()
    });
    let plain = NxdbClient::new(pa, tok.clone());
    let tls = NxdbClient::with_tls(ta, "localhost", tok.clone(), serve::tls_client_config(&cert).unwrap()).unwrap();
    // Warm both servers' shared store (first request opens it), so modes compare steady-state requests.
    plain.health().unwrap();
    hits(&plain.query("warm up", 1).unwrap());
    hits(&tls.query("warm up", 1).unwrap());

    // Health round trips isolate transport cost (no store work).
    let health = |c: &NxdbClient| {
        let mut ms: Vec<f64> = (0..300)
            .map(|_| {
                let t = Instant::now();
                c.health().unwrap();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        serde_json::json!({ "p50_ms": pct(&mut ms, 0.5), "p95_ms": pct(&mut ms, 0.95) })
    };
    let transport = serde_json::json!({ "plain_http_health": health(&plain), "tls13_health": health(&tls) });

    for &c in &clients {
        rows.push(report("in_process", c, run(&queries, c, local), &want));
        rows.push(report(
            "plain_http_loopback",
            c,
            run(&queries, c, |q| hits(&plain.query(q, LIMIT).unwrap())),
            &want,
        ));
        rows.push(report(
            "tls13_loopback",
            c,
            run(&queries, c, |q| hits(&tls.query(q, LIMIT).unwrap())),
            &want,
        ));
    }
    // Opening the store per request (the server's behaviour before NXDB-64b), on fewer queries: it is slow.
    let few = &queries[..queries.len().min(100)];
    rows.push(report(
        "open_store_per_request_in_process",
        1,
        run(few, 1, one_shot),
        &want[..few.len()],
    ));

    serve::stop_server(pa, &pstop);
    serve::stop_server(ta, &tstop);
    ph.join().unwrap().unwrap();
    th.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store_dir_files": std::fs::read_dir(&store_dir).map(|d| d.count()).unwrap_or(0),
            "queries_file": qfile.file_name().and_then(|f| f.to_str()),
            "limit": LIMIT, "transport": transport, "rows": rows,
        }))
        .unwrap()
    );
}

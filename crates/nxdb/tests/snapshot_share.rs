// =============================================================================
// File: crates/nxdb/tests/snapshot_share.rs
// Purpose: NXDB-57 end-to-end checks of read-only sharing: a signed snapshot of a store served on loopback, a
//          remote mirror that fetches only routed partitions by byte range and composes the same contexts as the
//          local store, a changed server-side byte refused, peer pull / re-share, and the endpoint's caps, identity
//          and route allow-list.
// Security: covers CWE-345 / CWE-347 (changed bytes, untrusted or missing signatures, wrong pins), CWE-22 (path
//           tricks in file routes), CWE-400 / CWE-770 (range caps, rate limits), CWE-306 (sign-in required) and
//           the read-only route set (no write route exists).
// =============================================================================

use nxdb::compose::{self, ComposeCfg};
use nxdb::snapshot::{self, DirSource, HttpSource, RangeSource, Trust};
use nxdb::snapshot_server::{self, ServeCfg};
use nxdb::store::{self, Store};
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb57-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A store of 6 topics x 2 shards x 10 documents (12 partitions), with a few repeated phrases across topics.
fn store(d: &Path) -> PathBuf {
    let topics = [
        ("Place", "River", "Stream"),
        ("Place", "Mountain", "Peak"),
        ("Agent", "Athlete", "Runner"),
        ("Agent", "Team", "Hockey"),
        ("Work", "Film", "Drama"),
        ("Work", "Book", "Novel"),
    ];
    let words = [
        "creek", "valley", "summit", "glacier", "relay", "marathon", "season", "league", "director", "premiere",
        "author", "chapter", "harbor", "orchard",
    ];
    let mut s = String::new();
    let mut id = 0u64;
    for (ti, (a, b, c)) in topics.iter().enumerate() {
        for shard in 0..2 {
            for k in 0..10 {
                id += 1;
                let w1 = words[(ti * 2 + k) % words.len()];
                let w2 = words[(ti * 3 + k + shard) % words.len()];
                let text = format!(
                    "Document {id} about the {w1} and the {w2} in topic {c}. The {c} {w1} story number {k} \
                     tells of a {w2} near the old harbor."
                );
                s.push_str(
                    &json!({"id": id, "l1": a, "l2": b, "l3": c, "shard": format!("{a}/{b}/{c}/s{shard:03}"),
                        "text": text})
                    .to_string(),
                );
                s.push('\n');
            }
        }
    }
    std::fs::write(d.join("corpus.jsonl"), s).unwrap();
    let out = d.join("store");
    store::build(&d.join("corpus.jsonl"), &out, 4).unwrap();
    out
}

const QUESTIONS: [&str; 6] = [
    "the creek and the valley",
    "Which summit has a glacier?",
    "marathon relay runner",
    "hockey league season",
    "film director premiere drama",
    "old harbor orchard",
];

/// The parts of a composed context that must be identical local vs remote.
fn ctx(st: &Store, q: &str) -> Vec<(String, String, String)> {
    let c = compose::compose(st, q, &ComposeCfg::default()).unwrap();
    c.chunks
        .into_iter()
        .map(|c| (c.source, c.partition_root, c.text))
        .collect()
}

fn key_hex(dir: &Path) -> [u8; 32] {
    let (k, _) = nxdb::sign::load_or_create_key(dir).unwrap();
    nxdb::sign::unhex::<32>(&nxdb::sign::public_key_hex(&k)).unwrap()
}

/// Raw HTTP request to the server; returns (status, body).
fn raw(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut v = Vec::new();
    s.read_to_end(&mut v).unwrap();
    let t = String::from_utf8_lossy(&v).into_owned();
    let status = t.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = t.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[test]
fn remote_mirror_gives_local_contexts_and_refuses_a_changed_byte() {
    let d = tmp("mirror");
    let st_dir = store(&d);
    let keys = d.join("keys");
    let snap = d.join("snap");
    let rep = snapshot::create(&st_dir, &snap, "test-snapshot", Some(&keys)).unwrap();
    assert!(
        rep.sliced_built,
        "the store had no sliced sketch; the snapshot builds one"
    );
    assert_eq!(rep.files, 2 + 12);
    assert!(!snap.join("ids.nxdbp").exists(), "the id index stays private");
    let trusted = key_hex(&keys);
    let v = snapshot::verify_dir(&snap, Some(&[trusted])).unwrap();
    assert!(v.ok && v.signed_by.is_some());

    let cfg = ServeCfg {
        bind: "127.0.0.1:0".parse().unwrap(),
        log: false,
        ..ServeCfg::default()
    };
    let (run, _) = snapshot_server::start(&snap, cfg).unwrap();
    let url = format!("http://{}", run.addr);
    let local = Store::open_with(&snap, 1024, nxdb::sliced::SlicedUse::Ram).unwrap();

    // Deny by default: an unknown key, a wrong pin.
    let src: Arc<dyn RangeSource> = Arc::new(HttpSource::new(&url, None).unwrap());
    let cache = d.join("cache");
    let other = key_hex(&d.join("other-keys"));
    assert!(snapshot::open_remote(src.clone(), &cache, &Trust::Keys(vec![other]), true).is_err());
    assert!(snapshot::open_remote(src.clone(), &cache, &Trust::Pin("0".repeat(64)), true).is_err());

    let (remote, mirror, open) = snapshot::open_remote(src.clone(), &cache, &Trust::Keys(vec![trusted]), true).unwrap();
    assert_eq!(open.snapshot_root, rep.snapshot_root);
    assert_eq!(open.open_files_fetched, 2, "router and sliced sketch only at open");
    // One exact question reads only the partitions its words route to.
    assert_eq!(ctx(&local, "Document 7 about"), ctx(&remote, "Document 7 about"));
    let s = mirror.stats();
    assert!(s.files > 0 && s.refused == 0);
    assert!(s.files < 12, "only routed partitions are fetched ({} of 12)", s.files);
    for q in QUESTIONS {
        assert_eq!(ctx(&local, q), ctx(&remote, q), "{q}");
    }

    // Context service: one round trip per prompt gives the same chunks.
    let http = HttpSource::new(&url, None).unwrap();
    let c = http.post_json("/v1/context", &json!({"q": QUESTIONS[0]})).unwrap();
    let srv: Vec<(String, String, String)> = c["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["source"].as_str().unwrap().to_string(),
                c["partition_root"].as_str().unwrap().to_string(),
                c["text"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(srv, ctx(&local, QUESTIONS[0]));

    // A second, fresh mirror: one narrow question, then a byte changes on the server side in a partition it has
    // not fetched yet.
    let (remote, mirror, _) = snapshot::open_remote(
        src.clone(),
        &d.join("cache2"),
        &Trust::Pin(rep.snapshot_root.clone()),
        false,
    )
    .unwrap();
    assert_eq!(ctx(&local, "Document 7 about"), ctx(&remote, "Document 7 about"));
    let fetched: Vec<String> = std::fs::read_dir(mirror.dir().join("parts"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let victim = (0..12)
        .map(|i| format!("p{i:06}.nxdbp"))
        .find(|n| !fetched.contains(n))
        .expect("an unfetched partition");
    let vp = snap.join("parts").join(&victim);
    let mut bytes = std::fs::read(&vp).unwrap();
    let at = bytes.len() - 10;
    bytes[at] ^= 0x01;
    std::fs::write(&vp, &bytes).unwrap();
    // Ask every question with every partition read: the changed one is refused, never used.
    let refused_before = mirror.stats().refused;
    let cfg = ComposeCfg {
        max_partitions: 64,
        per_leaf: 4,
        ..ComposeCfg::default()
    };
    let mut unreadable = 0;
    for q in QUESTIONS.iter().chain(["Document story number tells near"].iter()) {
        let c = compose::compose(&remote, q, &cfg).unwrap();
        unreadable += c.partitions_unreadable;
        assert!(!c.chunks.iter().any(|ch| ch.source.contains(&victim)));
    }
    assert!(unreadable > 0, "the changed partition is reported unreadable");
    assert!(
        mirror.stats().refused > refused_before,
        "the changed partition was refused"
    );
    assert!(
        !mirror.dir().join("parts").join(&victim).exists(),
        "nothing of it was published"
    );
    run.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn pull_copies_and_checks_every_file_and_the_copy_can_be_shared_on() {
    let d = tmp("pull");
    let st_dir = store(&d);
    let snap = d.join("snap");
    let rep = snapshot::create(&st_dir, &snap, "", None).unwrap();
    // Unsigned: pin the root learned out of band.
    let pin = Trust::Pin(rep.snapshot_root.clone());
    assert!(snapshot::pull(&DirSource::new(&snap), &d.join("bad"), &Trust::Keys(vec![[7u8; 32]])).is_err());
    let p = snapshot::pull(&DirSource::new(&snap), &d.join("peer1"), &pin).unwrap();
    assert_eq!(p.stats.files, 14);
    assert!(snapshot::verify_dir(&d.join("peer1"), None).unwrap().ok);
    // Mesh: a second peer pulls from the first one's copy and composes like the original.
    snapshot::pull(&DirSource::new(&d.join("peer1")), &d.join("peer2"), &pin).unwrap();
    let a = Store::open_with(&snap, 1024, nxdb::sliced::SlicedUse::Ram).unwrap();
    let b = Store::open_with(&d.join("peer2"), 1024, nxdb::sliced::SlicedUse::Ram).unwrap();
    for q in QUESTIONS {
        assert_eq!(ctx(&a, q), ctx(&b, q));
    }
    // A changed byte in the source: the pull fails and leaves no folder.
    let vp = snap.join("parts/p000003.nxdbp");
    let mut bytes = std::fs::read(&vp).unwrap();
    bytes[100] ^= 0x80;
    std::fs::write(&vp, &bytes).unwrap();
    assert!(snapshot::pull(&DirSource::new(&snap), &d.join("peer3"), &pin).is_err());
    assert!(!d.join("peer3").exists());
    assert!(!snapshot::verify_dir(&snap, None).unwrap().ok);
    // The server refuses to start on a snapshot that does not verify.
    let cfg = ServeCfg {
        bind: "127.0.0.1:0".parse().unwrap(),
        log: false,
        ..ServeCfg::default()
    };
    assert!(snapshot_server::start(&snap, cfg).is_err());
    // A planted, unlisted partition is reported too.
    std::fs::copy(d.join("peer1/parts/p000000.nxdbp"), d.join("peer1/parts/p000099.nxdbp")).unwrap();
    assert_eq!(snapshot::verify_dir(&d.join("peer1"), None).unwrap().unlisted.len(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn snapshot_refuses_stores_with_edits_and_existing_folders() {
    let d = tmp("edits");
    let st_dir = store(&d);
    std::fs::create_dir(d.join("exists")).unwrap();
    assert!(snapshot::create(&st_dir, &d.join("exists"), "", None).is_err());
    let mut st = Store::open(&st_dir, 64).unwrap();
    st.teach_with_source("Place/River/Stream", "Taught text about a creek.", None, None)
        .unwrap();
    drop(st);
    let e = snapshot::create(&st_dir, &d.join("s"), "", None).unwrap_err();
    assert!(e.contains("compact"), "{e}");
    assert!(!d.join("s").exists(), "half-made folder removed");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn endpoint_caps_identity_and_read_only_routes() {
    let d = tmp("server");
    let st_dir = store(&d);
    let snap = d.join("snap");
    snapshot::create(&st_dir, &snap, "", None).unwrap();
    // Plain HTTP never binds off loopback; a public gateway needs signed-in users.
    let mut cfg = ServeCfg {
        bind: "0.0.0.0:0".parse().unwrap(),
        log: false,
        ..ServeCfg::default()
    };
    assert!(snapshot_server::start(&snap, cfg.clone()).is_err());
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.public = true;
    assert!(snapshot_server::start(&snap, cfg.clone()).is_err());

    let (token, hash) = snapshot_server::new_token().unwrap();
    let users_file = d.join("users.txt");
    std::fs::write(&users_file, format!("# test users\nalice {hash}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A users file that other accounts can change is refused: a planted line would let its writer in (CWE-732).
        std::fs::set_permissions(&users_file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(snapshot_server::read_users(&users_file)
            .unwrap_err()
            .contains("writable"));
        std::fs::set_permissions(&users_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    cfg.users = Some(snapshot_server::read_users(&users_file).unwrap());
    cfg.per_user_per_min = 3;
    cfg.per_ip_per_min = 1000;
    let (run, rep) = snapshot_server::start(&snap, cfg).unwrap();
    assert!(rep.identity && rep.rate_limit);
    let a = run.addr;
    let h = |extra: &str, line: &str| format!("{line}\r\nHost: x\r\n{extra}Content-Length: 0\r\n\r\n");
    let auth = format!("Authorization: Bearer {token}\r\n");
    // No token / wrong token: 401.
    assert_eq!(raw(a, &h("", "GET /v1/snapshot/manifest HTTP/1.1")).0, 401);
    assert_eq!(
        raw(
            a,
            &h("Authorization: Bearer nope\r\n", "GET /v1/snapshot/manifest HTTP/1.1")
        )
        .0,
        401
    );
    // With the token: the manifest; path tricks and unknown routes: 404; ranges are required and capped.
    assert_eq!(raw(a, &h(&auth, "GET /v1/snapshot/manifest HTTP/1.1")).0, 200);
    assert_eq!(
        raw(a, &h(&auth, "GET /v1/snapshot/files/../snapshot.nxdbp HTTP/1.1")).0,
        404
    );
    assert_eq!(
        raw(a, &h(&auth, "GET /v1/snapshot/files/parts/p000000.nxdbp HTTP/1.1")).0,
        416
    );
    // Three requests per minute for this user: the fourth is rate limited.
    assert_eq!(raw(a, &h(&auth, "POST /v1/teach HTTP/1.1")).0, 429);
    // A second user is not slowed by the first (fresh server with rate limiting off checks the toggle).
    run.stop();
    let (t2, h2) = snapshot_server::new_token().unwrap();
    let mut users = HashMap::new();
    users.insert(h2, "bob".to_string());
    let cfg = ServeCfg {
        bind: "127.0.0.1:0".parse().unwrap(),
        log: false,
        rate_limit: false,
        per_user_per_min: 1,
        users: Some(users),
        ..ServeCfg::default()
    };
    let (run, _) = snapshot_server::start(&snap, cfg).unwrap();
    let a = run.addr;
    let auth = format!("Authorization: Bearer {t2}\r\n");
    for _ in 0..3 {
        assert_eq!(raw(a, &h(&auth, "GET /v1/snapshot/manifest HTTP/1.1")).0, 200);
    }
    // No write route exists; smuggling shapes are refused; oversized bodies refused before reading.
    assert_eq!(raw(a, &h(&auth, "POST /v1/teach HTTP/1.1")).0, 404);
    assert_eq!(raw(a, &h(&auth, "DELETE /v1/query HTTP/1.1")).0, 405);
    let te = format!("POST /v1/query HTTP/1.1\r\nHost: x\r\n{auth}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    assert_eq!(raw(a, &te).0, 501);
    let big = format!("POST /v1/query HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: 999999999\r\n\r\n");
    assert_eq!(raw(a, &big).0, 413);
    let range = format!("{auth}Range: bytes=0-{}\r\n", snapshot::MAX_RANGE);
    assert_eq!(
        raw(a, &h(&range, "GET /v1/snapshot/files/router.nxdbp HTTP/1.1")).0,
        416
    );
    // Query route answers with matches; unknown JSON fields refused.
    let body = json!({"q": "old harbor"}).to_string();
    let q = format!(
        "POST /v1/query HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (st, b) = raw(a, &q);
    assert_eq!(st, 200, "{b}");
    assert!(b.contains("matches"));
    let body = json!({"q": "x", "teach": true}).to_string();
    let q = format!(
        "POST /v1/query HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(raw(a, &q).0, 400);
    // The HTTP source with the token reads a range through the same checks.
    let src = HttpSource::new(&format!("http://{a}"), Some(t2.clone())).unwrap();
    assert_eq!(src.range("router.nxdbp", 0, 8).unwrap(), b"NXDBPRT1");
    run.stop();
    let _ = std::fs::remove_dir_all(&d);
}

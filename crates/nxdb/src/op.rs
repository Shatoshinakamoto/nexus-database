// =============================================================================
// File: crates/nxdb/src/op.rs
// Purpose: NXDB-52, `nxdb store op STORE [--write]`: one store operation per process, asked as ONE JSON request on
//          stdin and answered as one JSON object on stdout (format `nxdb-op-v1`). It is the helper interface of
//          nexus-engine's runtime op route (`POST /v1/nexus/nxdb/op`, crates/nexus-runtime/src/nxdb_routes.rs), which
//          does not link this crate: it runs `nxdb` in a jail (read-only for the read ops; for the write ops a jail
//          that may change files only inside the store folder) and relays the answer. Operations (catdb `op` route
//          parity): `stats`, `passages`, `research_lookup` (read); `teach`, `forget`, `research_remember`, `import`
//          (write, only with `--write`).
//
// Inputs:  the store folder (from the runtime's owner-written config, argv); the request (untrusted: it carries text
//          a person or an agent sent the runtime). Outputs: `{"format":"nxdb-op-v1","ok":true,"result":{...}}` or
//          `{"format":"nxdb-op-v1","ok":false,"error":"<fixed code>"}`.
// Security controls:
//   - All untrusted data arrives on stdin, never argv (CWE-214: other local users can read a process's argv) and
//     never through a shell (CWE-78).
//   - Deny by default: a write op without `--write` is refused (`read_only`) before the store is opened, so the
//     runtime can run read ops with no write capability at all (NIST AC-6). Unknown ops and unknown keys are refused
//     (`serde(deny_unknown_fields)`, CWE-20, CWE-915).
//   - Bounded input: the request is read to at most MAX_REQUEST_BYTES (16 MiB Markdown plus JSON escaping); each
//     field is checked again by the store (topic syntax, 64 KiB teach text, 256 KiB page, 16 MiB Markdown, 4 KiB
//     source, link rules) (CWE-400, CWE-20).
//   - Fixed error codes only: store messages can hold paths, so they are mapped to a short allow-list of codes and
//     never printed (CWE-209). The full message is not logged either (the runtime discards stderr).
//   - A research lookup through this interface never counts a hit (no write on a read op).
// Dependencies: serde, serde_json (pinned); crate::store. No new dependency.
// =============================================================================

use crate::sliced::SlicedUse;
use crate::store::{self, EditStore, Store};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

/// Answer format label.
pub const FORMAT: &str = "nxdb-op-v1";
/// Largest request read from stdin: 16 MiB of Markdown with room for JSON escaping.
pub const MAX_REQUEST_BYTES: usize = 40 << 20;
/// Operations that change the store.
pub const WRITE_OPS: &[&str] = &["teach", "forget", "research_remember", "import"];
/// Operations that only read it.
pub const READ_OPS: &[&str] = &["stats", "passages", "research_lookup"];

/// One request (`nxdb store op` stdin). Every field but `op` is optional here; each op checks what it needs.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpRequest {
    pub op: String,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub ttl_days: Option<u32>,
    /// `import`: the citation name (file name).
    #[serde(default)]
    pub name: Option<String>,
    /// `import`: the document as Markdown (already converted by the caller).
    #[serde(default)]
    pub markdown: Option<String>,
    #[serde(default)]
    pub chunk_chars: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
}

/// A fixed error code (never a path or a store message: CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpError(pub &'static str);

/// Maps a store error message to a fixed code by its documented wording. Shared with the MCP server.
///
/// Security: the message itself is dropped (it can hold paths, CWE-209).
pub fn code_of(e: &str) -> &'static str {
    if e.starts_with("topic") {
        "bad_topic"
    } else if e.starts_with("link") {
        "bad_url"
    } else if e.starts_with("no document with id") {
        "unknown_id"
    } else if e.starts_with("title") {
        "bad_title"
    } else if e.starts_with("source") {
        "bad_source"
    } else if e.starts_with("time-to-live") || e.contains("ttl") {
        "bad_ttl"
    } else if e.starts_with("text") || e.contains("words") || e.contains("UTF-8") || e.contains("NUL") {
        "bad_text"
    } else if e.contains("already in the store") {
        "id_taken"
    } else if e.contains("another writer") || e.contains("locked") || e.contains("changed since") {
        "store_busy"
    } else {
        "edit_refused"
    }
}

fn need<T>(v: Option<T>) -> Result<T, OpError> {
    v.ok_or(OpError("missing_field"))
}

fn to_json<T: serde::Serialize>(v: T) -> Result<Value, OpError> {
    serde_json::to_value(v).map_err(|_| OpError("encode"))
}

/// Runs one operation on store folder `dir`. `write` is the `--write` flag: without it the write ops are refused.
///
/// Errors: `unknown_op`, `read_only`, `missing_field`, `not_a_store` (the folder does not open as a store), the
/// codes of [`code_of`], `bad_limit`.
pub fn run(dir: &Path, req: OpRequest, write: bool) -> Result<Value, OpError> {
    let op = req.op.as_str();
    if !WRITE_OPS.contains(&op) && !READ_OPS.contains(&op) {
        return Err(OpError("unknown_op"));
    }
    // SECURITY: deny by default; a write without --write never opens the store for editing (NIST AC-6).
    if WRITE_OPS.contains(&op) && !write {
        return Err(OpError("read_only"));
    }
    let edit = || EditStore::open_with(dir, SlicedUse::OneShot).map_err(|_| OpError("not_a_store"));
    match op {
        "stats" => {
            let st = Store::open_with(dir, 0, SlicedUse::OneShot).map_err(|_| OpError("not_a_store"))?;
            to_json(st.stats())
        }
        "passages" => {
            let st = Store::open_with(dir, 0, SlicedUse::OneShot).map_err(|_| OpError("not_a_store"))?;
            let p = st
                .passages(req.topic.as_deref(), req.limit.unwrap_or(50), req.offset.unwrap_or(0))
                .map_err(|e| {
                    OpError(if e.starts_with("topic") {
                        "bad_topic"
                    } else {
                        "bad_limit"
                    })
                })?;
            to_json(p)
        }
        // A lookup through the op interface never counts a hit: a read op writes nothing.
        "research_lookup" => to_json(store::research_lookup_dir(dir, &need(req.url)?, false).map_err(|e| {
            OpError(if e.starts_with("link") {
                "bad_url"
            } else {
                "research_unavailable"
            })
        })?),
        "teach" => {
            let (topic, text) = (need(req.topic)?, need(req.text)?);
            let mut st = edit()?;
            to_json(
                st.teach_with_source(&topic, &text, req.id, req.source.as_deref())
                    .map_err(|e| OpError(code_of(&e)))?,
            )
        }
        "forget" => {
            let id = need(req.id)?;
            let mut st = edit()?;
            to_json(st.forget(id).map_err(|e| OpError(code_of(&e)))?)
        }
        "research_remember" => {
            let (url, text, topic) = (need(req.url)?, need(req.text)?, need(req.topic)?);
            let mut st = edit()?;
            let ttl = req.ttl_days.filter(|t| *t > 0);
            to_json(
                st.research_remember(&url, req.title.as_deref().unwrap_or(""), &text, &topic, ttl)
                    .map_err(|e| OpError(code_of(&e)))?,
            )
        }
        "import" => {
            let (topic, name, md) = (need(req.topic)?, need(req.name)?, need(req.markdown)?);
            let chunk = req
                .chunk_chars
                .unwrap_or(store::DEFAULT_CHUNK_CHARS)
                .clamp(store::MIN_CHUNK_CHARS, store::MAX_CHUNK_CHARS);
            if md.len() > store::MAX_DOC_MARKDOWN_BYTES {
                return Err(OpError("document_too_large"));
            }
            // NXDB-38b: the same document again (same Markdown, topic, name and part size) with every part still in
            // the store is answered from the import record, nothing written.
            let key = store::import_key(&topic, &store::citation_name(&name), chunk, "md", "text", md.as_bytes());
            if let Some(r) = store::import_unchanged(dir, &key, &topic, &name).map_err(|e| OpError(code_of(&e)))? {
                return to_json(r);
            }
            let mut st = edit()?;
            to_json(
                st.import_document_keyed(&topic, &name, &md, chunk, Some(&key))
                    .map_err(|e| OpError(code_of(&e)))?,
            )
        }
        _ => Err(OpError("unknown_op")),
    }
}

/// Parses a request (bytes from stdin) and runs it; always returns the answer object (`ok` true or false).
pub fn answer(dir: &Path, request: &[u8], write: bool) -> Value {
    let r = if request.len() > MAX_REQUEST_BYTES {
        Err(OpError("request_too_large"))
    } else {
        serde_json::from_slice::<OpRequest>(request)
            .map_err(|_| OpError("bad_request"))
            .and_then(|req| run(dir, req, write))
    };
    match r {
        Ok(v) => json!({"format": FORMAT, "ok": true, "result": v}),
        Err(e) => json!({"format": FORMAT, "ok": false, "error": e.0}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn store(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-op-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let a = json!({"id": 0, "l1": "A", "l2": "B", "l3": "x1", "shard": "A/B/x1/s000",
                       "text": "red apple fruit sweet orchard"});
        let b = json!({"id": 1, "l1": "A", "l2": "B", "l3": "z1", "shard": "A/B/z1/s000",
                       "text": "mountain river valley stream"});
        std::fs::write(d.join("corpus.jsonl"), format!("{a}\n{b}\n")).unwrap();
        store::build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        d
    }

    fn ask(dir: &Path, v: Value, write: bool) -> Value {
        answer(dir, v.to_string().as_bytes(), write)
    }

    #[test]
    fn ops_answer_with_fixed_codes_and_writes_need_the_flag() {
        let d = store("ops");
        let s = d.join("store");
        // Read ops work without --write; write ops are refused before the store is opened.
        let st = ask(&s, json!({"op": "stats"}), false);
        assert_eq!(st["result"]["documents"], 2, "{st}");
        let ro = ask(&s, json!({"op": "teach", "topic": "A/C", "text": "comet tail"}), false);
        assert_eq!(
            (ro["ok"].clone(), ro["error"].clone()),
            (json!(false), json!("read_only"))
        );
        // Unknown ops, unknown keys, bad JSON, missing fields.
        assert_eq!(ask(&s, json!({"op": "compact"}), true)["error"], "unknown_op");
        assert_eq!(
            ask(&s, json!({"op": "stats", "path": "/etc"}), true)["error"],
            "bad_request"
        );
        assert_eq!(answer(&s, b"not json", true)["error"], "bad_request");
        assert_eq!(ask(&s, json!({"op": "forget"}), true)["error"], "missing_field");
        // Teach, see it, forget it.
        let t = ask(
            &s,
            json!({"op": "teach", "topic": "A/C", "text": "comet tail ice", "source": "n.md"}),
            true,
        );
        assert_eq!(t["format"], FORMAT);
        let id = t["result"]["id"].as_u64().unwrap();
        let p = ask(&s, json!({"op": "passages", "topic": "A/C"}), false);
        assert_eq!(p["result"]["passages"][0]["id"], id);
        assert_eq!(
            ask(&s, json!({"op": "forget", "id": id}), true)["result"]["op"],
            "forget"
        );
        assert_eq!(ask(&s, json!({"op": "forget", "id": id}), true)["error"], "unknown_id");
        // Store refusals become fixed codes, never messages with paths.
        let bad = ask(&s, json!({"op": "teach", "topic": "../x", "text": "a b"}), true);
        assert_eq!(bad["error"], "bad_topic");
        assert_eq!(
            ask(&s, json!({"op": "passages", "limit": 0}), false)["error"],
            "bad_limit"
        );
        // Research: remember, then a lookup that does not count a hit.
        let rr = ask(
            &s,
            json!({"op": "research_remember", "url": "https://example.org/p", "title": "P",
                   "text": "lunar crater basalt rim", "topic": "A/R"}),
            true,
        );
        assert_eq!(rr["ok"], true, "{rr}");
        let lk = ask(
            &s,
            json!({"op": "research_lookup", "url": "https://example.org/p"}),
            false,
        );
        assert_eq!(lk["result"]["status"], "fresh");
        assert_eq!(lk["result"]["hits"], 0);
        assert_eq!(
            ask(&s, json!({"op": "research_lookup", "url": "file:///etc/passwd"}), false)["error"],
            "bad_url"
        );
        // A link or source that carries a secret has the same fixed codes; nothing is stored and nothing is echoed.
        for (req, code) in [
            (
                json!({"op": "research_remember", "url": "https://e.org/p?token=HUSH-7", "title": "T",
                    "text": "words of a page", "topic": "A/R"}),
                "bad_url",
            ),
            (
                json!({"op": "teach", "topic": "A/D", "text": "words of a page", "source": "https://e.org/p?token=HUSH-7"}),
                "bad_source",
            ),
            (
                json!({"op": "import", "topic": "A/D", "name": "https://e.org/p?token=HUSH-7", "markdown": "words"}),
                "bad_source",
            ),
        ] {
            let r = ask(&s, req, true);
            assert_eq!(r["error"], code, "{r}");
            assert!(!r.to_string().contains("HUSH"), "{r}");
        }
        // Import, then the same document again writes nothing.
        let md = "# Guide\n\nThe pack command writes a partition file.";
        let i1 = ask(
            &s,
            json!({"op": "import", "topic": "A/D", "name": "g.md", "markdown": md}),
            true,
        );
        assert!(i1["result"]["new"].as_u64().unwrap() >= 1, "{i1}");
        let i2 = ask(
            &s,
            json!({"op": "import", "topic": "A/D", "name": "g.md", "markdown": md}),
            true,
        );
        assert_eq!(i2["result"]["new"], 0);
        // A folder that is not a store.
        assert_eq!(ask(&d, json!({"op": "stats"}), false)["error"], "not_a_store");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

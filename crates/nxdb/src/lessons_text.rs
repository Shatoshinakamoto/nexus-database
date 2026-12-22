// =============================================================================
// File: crates/nxdb/src/lessons_text.rs   (module `lessons::text`)
// Purpose: NXDB-55 text rules of the experience memory: secret scrubbing, error-shape normalisation, lesson
//          signatures, tool / signature allow-lists, near-shape hints and calendar helpers. Ported unchanged from
//          nexus-engine crates/nexus-catdb/src/lessons.rs (same owner, same licence MIT OR Apache-2.0) so one error
//          gets the SAME shape and the SAME signature in catdb and in NXDB: a lesson learned in one can be looked up
//          in the other, and the LRN tests mirrored on NXDB see the same groups.
// Inputs:  tool labels, error / context / fix text from agents, tools and test output (UNTRUSTED: may hold secrets
//          or prompt-injection text).
// Outputs: scrubbed text, shapes, 32-hex signatures, dates.
// Security controls:
//   - CWE-532 / CWE-200 / CWE-522: `scrub` removes PEM blocks, bearer / basic tokens, `key=value` secrets, link
//     credentials, known token prefixes and long high-entropy words BEFORE anything is stored (best effort: an
//     unknown token format may pass; lesson files are owner-only for that reason).
//   - CWE-20: tool labels `[A-Za-z0-9_.:/-]{1,64}`, signatures 32 lower-case hex digits, allow-listed.
//   - CWE-400: shapes cut to 300 characters; callers cut input to 16 KiB before normalising; `cut` never splits a
//     UTF-8 character.
// Dependencies: sha2 (pinned, FIPS 180-4 SHA-256); crate::partition::hex. No new crate.
// =============================================================================

use sha2::{Digest, Sha256};

/// Longest error shape kept in a lesson (characters).
pub const MAX_SHAPE_CHARS: usize = 300;

/// Cuts `s` to at most `max` bytes on a character boundary, marking the cut with `…` (as catdb does).
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Tool labels: `[A-Za-z0-9_.:/-]{1,64}` (CWE-20), e.g. `filesystem.read_text_file`, `cargo:test`.
///
/// Returns the trimmed label, or `None` when it is not allowed.
pub fn check_tool(tool: &str) -> Option<&str> {
    let t = tool.trim();
    // SECURITY: allow-list of characters and a length cap before the label is used as a key or a topic (CWE-20).
    let ok = !t.is_empty()
        && t.len() <= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'));
    ok.then_some(t)
}

/// A lesson signature: exactly 32 lower-case hex digits (CWE-20).
pub fn check_signature(sig: &str) -> bool {
    sig.len() == 32 && sig.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "akia",
    "aiza",
    "hf_",
    "glpat-",
    "npm_",
    "pypi-",
];
/// Endings of names whose value is a secret (one list for the crate: `scrub` here, `link_secret` in
/// store_research.rs).
pub(crate) const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "auth",
    "credential",
    "key",
];

/// True when `word` looks like a secret: a known token prefix, or a long high-entropy run.
pub(crate) fn looks_secret(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'));
    let lw = w.to_ascii_lowercase();
    if SECRET_PREFIXES
        .iter()
        .any(|p| lw.starts_with(p) && w.len() >= p.len() + 8)
    {
        return true;
    }
    // Long high-entropy-looking runs (keys, tokens, signed URLs): base64/hex-ish characters with letters AND digits,
    // and one piece between `_` / `-` / `.` separators of 20+ characters. Structured ids made of short pieces (test
    // run ids, dates, versions) stay readable.
    w.len() >= 20
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'.'))
        && w.split(['_', '-', '.']).any(|seg| {
            seg.len() >= 20 && seg.bytes().any(|b| b.is_ascii_digit()) && seg.bytes().any(|b| b.is_ascii_alphabetic())
        })
}

/// Removes secrets from untrusted text before it is stored (CWE-532, CWE-200).
///
/// Redacts: PEM blocks (everything after `-----BEGIN`), the word after `Bearer` / `Basic`, values of `key=value` /
/// `key: value` pairs whose key names a secret, `user:password@` in links, known token prefixes and long
/// high-entropy strings. Best effort: an unknown token format may still pass; keep lesson files owner-only.
pub fn scrub(text: &str) -> String {
    // SECURITY: a private key block is cut whole, with everything after it (CWE-321 / CWE-532).
    let text = match text.find("-----BEGIN") {
        Some(i) => format!("{}<redacted pem>", &text[..i]),
        None => text.to_string(),
    };
    let mut out = String::with_capacity(text.len());
    let mut redact_next = false;
    for part in text.split_inclusive(char::is_whitespace) {
        let word = part.trim_end();
        let ws = &part[word.len()..];
        let lw = word.to_ascii_lowercase();
        let mut w = word.to_string();
        if redact_next && !word.is_empty() {
            w = "<redacted>".into();
            redact_next = false;
        } else if lw == "bearer" || lw == "basic" || lw.ends_with("bearer") {
            redact_next = true;
        } else if let Some(pos) = word.find("://") {
            // SECURITY: credentials in links (scheme://user:pass@host) are cut out (CWE-522).
            let rest = &word[pos + 3..];
            if let Some(at) = rest.find('@') {
                if !rest[..at].contains('/') {
                    w = format!("{}<redacted>@{}", &word[..pos + 3], &rest[at + 1..]);
                }
            }
            if looks_secret(rest) {
                w = format!("{}<redacted>", &word[..pos + 3]);
            }
        } else if let Some(sep) = word.find(['=', ':']) {
            let key = lw[..sep].trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
            let val = &word[sep + 1..];
            if SECRET_KEYS.iter().any(|k| key.ends_with(k)) {
                if val.is_empty() {
                    redact_next = true; // `password: hunter2` spelled with a space
                } else {
                    w = format!("{}<redacted>", &word[..=sep]);
                }
            } else if looks_secret(val) {
                w = format!("{}<redacted>", &word[..=sep]);
            }
        }
        if w == word && looks_secret(word) {
            w = "<redacted>".into();
        }
        out.push_str(&w);
        out.push_str(ws);
    }
    out
}

/// Digit runs -> one `#` each (`line 12` and `line 40` give the same word).
fn hash_digits(s: &str) -> String {
    let mut t = String::with_capacity(s.len());
    let mut prev = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !prev {
                t.push('#');
            }
            prev = true;
        } else {
            t.push(c);
            prev = false;
        }
    }
    t
}

/// The error's *shape*: scrubbed, lower case, with values replaced by placeholders, so the same failure with other
/// paths, numbers, ids or quoted names gives the same shape (catdb's rules, LRN-1 and LRN-PC-2).
pub fn normalize(error: &str) -> String {
    let s = scrub(error).to_lowercase();
    // Quoted values first: '…', "…", `…` -> <q>, EXCEPT a test or symbol name: kept verbatim when it names a symbol
    // path (`a::b`) or follows `thread` (Rust's panicking test), so different failing tests stay different lessons.
    let mut q = String::with_capacity(s.len());
    let mut open: Option<char> = None;
    let mut inner = String::new();
    for c in s.chars() {
        match open {
            Some(o) if c == o => {
                let keep = inner.len() <= 96
                    && !inner.is_empty()
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_:.<>-".contains(&b))
                    && (inner.contains("::") || q.trim_end().ends_with("thread"));
                if keep {
                    q.push('\'');
                    q.push_str(&inner);
                    q.push('\'');
                } else {
                    q.push_str("<q>");
                }
                inner.clear();
                open = None;
            }
            Some(_) => inner.push(c),
            None if matches!(c, '\'' | '"' | '`') => open = Some(c),
            None => q.push(c),
        }
    }
    if open.is_some() {
        q.push_str("<q>");
    }
    let mut words = Vec::new();
    for w in q.split_whitespace() {
        let core = w.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'));
        let token = if core.len() > 2 && core.starts_with('\'') && core.ends_with('\'') {
            // A kept test/symbol name: verbatim, digits included (cap_281 is not cap_282).
            core.to_string()
        } else if core.contains('/') || core.contains('\\') {
            // SECURITY / privacy: keep the file name, drop the folders (they hold user names and temp dirs, CWE-200)
            // and `:line:col` (lines move with every edit).
            let base = core.rsplit(['/', '\\']).next().unwrap_or("");
            let base = base.split(':').next().unwrap_or("");
            if !base.is_empty()
                && base.len() <= 64
                && base.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                format!("<path:{}>", hash_digits(base))
            } else {
                "<path>".to_string()
            }
        } else if core.starts_with("0x") && core.len() > 2 {
            "<hex>".to_string()
        } else if core.len() >= 8
            && core.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            && core.bytes().any(|b| b.is_ascii_digit())
        {
            "<id>".to_string()
        } else {
            hash_digits(core)
        };
        if !token.is_empty() {
            words.push(token);
        }
    }
    let joined = words.join(" ");
    match joined.char_indices().nth(MAX_SHAPE_CHARS) {
        Some((i, _)) => joined[..i].to_string(),
        None => joined,
    }
}

/// Lesson id: SHA-256 over a domain label, tool and shape; the first 16 bytes as lower-case hex (catdb's id).
pub fn signature(tool: &str, shape: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS-LESSON-V1\n");
    h.update(tool.as_bytes());
    h.update(b"\n");
    h.update(shape.as_bytes());
    crate::partition::hex(&h.finalize()[..16])
}

/// LRN-10 similarity between two shapes: exactly one differing ordinary word at the same position (not a kept test
/// name or a path), in shapes of 4+ words. catdb's measured rule (3-shingle Jaccard was dropped after LRN-PC-2).
pub fn shape_similarity(a: &str, b: &str) -> Option<(&'static str, f64)> {
    let wa: Vec<&str> = a.split_whitespace().collect();
    let wb: Vec<&str> = b.split_whitespace().collect();
    if wa.len() != wb.len() || wa.len() < 4 {
        return None;
    }
    let diffs: Vec<(&&str, &&str)> = wa.iter().zip(&wb).filter(|(x, y)| x != y).collect();
    let names = |w: &str| w.starts_with('\'') || w.starts_with("<path");
    match diffs.as_slice() {
        [(x, y)] if !names(x) && !names(y) => Some(("one_slot", 1.0 - 1.0 / wa.len() as f64)),
        _ => None,
    }
}

/// Unix seconds -> `YYYY-MM-DD` (civil calendar, H. Hinnant's algorithm).
pub fn ymd(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DDTHH:MM:SSZ` -> unix seconds (UTC); `None` when malformed (CWE-20: every field range-checked).
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d, hh, mm, ss) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (H. Hinnant), inverse of `ymd`.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Store topic of a tool's lessons: `lessons/<slug>`, slug = lower-case tool label with every character outside
/// `[a-z0-9_]` turned into `_`, at most 48 characters (NXDB topic names allow `[A-Za-z0-9_/]`, so catdb's `-`
/// becomes `_` too).
pub fn tool_topic(tool: &str) -> String {
    let mut s: String = tool
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    s.truncate(48);
    format!("lessons/{s}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ported from catdb's unit tests (same inputs, same expected outputs).
    #[test]
    fn normalize_groups_value_variants() {
        let a = normalize("file /tmp/a1/x.rs:12 not found (os error 2) id 9f3c2a1b7d");
        let b = normalize("File /tmp/b7/x.rs:40 not found (os error 2) id 0a1b2c3d4e");
        assert_eq!(a, b);
        assert_eq!(a, "file <path:x.rs> not found os error # id <id>");
        assert_eq!(
            normalize("unknown column 'foo' at line 3"),
            normalize("unknown column \"bar_baz\" at line 99")
        );
        assert_ne!(normalize("permission denied"), normalize("not found"));
    }

    #[test]
    fn panics_of_different_tests_are_different_shapes() {
        let p = |t: &str, f: &str, l: u32| {
            normalize(&format!(
                "thread '{t}' panicked at {f}:{l}:9:\nassertion `left == right` failed\n  left: 3\n right: 4"
            ))
        };
        let a = p("tests::cap_281_pins", "crates/nexus-proxy/tests/caps.rs", 120);
        assert_eq!(
            a,
            p(
                "tests::cap_281_pins",
                "/home/someone/w/crates/nexus-proxy/tests/caps.rs",
                133
            )
        );
        assert_ne!(a, p("tests::cap_282_pins", "crates/nexus-proxy/tests/caps.rs", 120));
        assert_ne!(a, p("tests::cap_281_pins", "crates/nexus-proxy/tests/other.rs", 120));
        assert!(
            a.starts_with("thread 'tests::cap_281_pins' panicked at <path:caps.rs>"),
            "{a}"
        );
        assert_eq!(normalize("no file /tmp/build-99"), normalize("no file /var/build-7"));
        assert_ne!(
            normalize("thread 'alpha_test' panicked at a.rs:1:1"),
            normalize("thread 'beta_test' panicked at a.rs:1:1")
        );
        assert_eq!(normalize("linker `cc` not found"), normalize("linker `gcc` not found"));
        assert_eq!(normalize("thread 'a b' x"), "thread <q> x");
    }

    #[test]
    fn scrub_removes_common_secrets() {
        let s = scrub(
            "auth failed: Authorization: Bearer abcDEF123456 for https://bob:hunter2@db.example.org/x \
             password=hunter2 key: sk-ABCDEF0123456789 token ghp_0123456789abcdefABCDEF0123456789 ok",
        );
        for leaked in [
            "abcDEF123456",
            "hunter2",
            "sk-ABCDEF0123456789",
            "ghp_0123456789abcdefABCDEF0123456789",
        ] {
            assert!(!s.contains(leaked), "{leaked} leaked: {s}");
        }
        assert!(s.contains("db.example.org") && s.ends_with("ok"), "{s}");
        assert_eq!(
            scrub(concat!("x -----BEGIN ", "PRIVATE KEY----- abc")),
            "x <redacted pem>"
        );
    }

    #[test]
    fn ymd_is_correct() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(1_765_238_400), "2025-12-09");
        assert_eq!(parse_utc("2025-12-09T00:00:00Z"), Some(1_765_238_400));
        assert_eq!(
            parse_utc("2026-11-23T19:06:17Z").map(ymd).as_deref(),
            Some("2026-11-23")
        );
        assert_eq!(parse_utc("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_utc("junk"), None);
    }

    #[test]
    fn signatures_match_catdb_and_topics_are_valid() {
        // Same domain label and truncation as catdb: one error, one id in both databases.
        let s = signature("cargo:test", "linker <q> not found");
        assert!(check_signature(&s));
        assert_eq!(s, signature("cargo:test", "linker <q> not found"));
        assert_ne!(s, signature("cargo:build", "linker <q> not found"));
        assert_eq!(tool_topic("Cargo:test-x.y"), "lessons/cargo_test_x_y");
        assert!(crate::router::valid_topic(&tool_topic("filesystem.read_text_file")));
        assert_eq!(check_tool(" fs.read "), Some("fs.read"));
        assert!(check_tool("bad tool!").is_none() && check_tool("").is_none());
        assert!(!check_signature("ZZ") && !check_signature(&"A".repeat(32)));
    }
}

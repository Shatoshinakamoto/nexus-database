// =============================================================================
// File: crates/nxdb/src/body_prospective.rs
// Purpose: NXDB-58.19 (EMB-19 carried into NXDB, plan section 2.16): prospective memory of an embodied body. "When X
//          happens, create task Y": Ed25519-signed, rate-limited event-condition triggers over events NEXUS observes
//          (`atlas_state`, `sound`, `file`, `task_done`, `time`). Feeding an event re-verifies every candidate
//          trigger's signature and trust, checks its pattern, expiry, fire cap and cooldown, and then ADDS A PENDING
//          TASK to the body's task ledger: a trigger never acts by itself, it only creates work the ledger tracks.
//          Same public operations, validation, limits, error codes and outcomes as nexus-embodb `prospective.rs`
//          (the signed body text is the same JSON, so a trigger signed for one store verifies on the other).
//          What NXDB changes: triggers are entries of the body's records faculty (`body_records.rs`), so every
//          register / revoke / firing is a record of the body's hash-chained journal (verified with the body,
//          readable as of a past moment) instead of a row of a separate SQLite file; the created task lives in
//          the same body's ledger.
// Inputs:  signed triggers (UNTRUSTED until the signature and the trust list check out), trusted public keys
//          (operator-chosen), observed events (event kind, key, time) from sensors (UNTRUSTED).
// Outputs: stored trigger list, created ledger task ids, names of triggers that were rate-limited or expired.
// Storage: kind `trig`, key `<event_kind>/<name>` -> the signed envelope and counters (event kinds and names hold no
//          `/`, so a prefix scan of `<event_kind>/` is embodb's `WHERE event_kind=? ORDER BY name`); kind
//          `trig_name`, key `<name>` -> `{"k": event_kind}` (lookup by name for revoke / replace); kind `trig_fire`,
//          key `<event_kind>/<name>` -> `[last_fired_ms, fire_count]` (NXDB-58.19b: a firing journals these few
//          bytes instead of rewriting the signed envelope; when absent, the envelope's own counters hold, as in
//          bodies written before 58.19b).
// Security controls:
//   - Authenticity and integrity (NIST SI-7, CWE-345, CWE-347): the Ed25519 signature is verified on register AND
//     again on every firing, against the operator's trusted keys; a stored trigger whose signature no longer
//     verifies (or whose key is no longer trusted) is skipped, never fired.
//   - Rate limits and expiry (CWE-770, CWE-400): cooldown >= 1 s, optional fire cap and expiry; <= 1,000 triggers.
//   - Least privilege (OWASP LLM06, NIST AC-6): firing only adds a pending ledger task; no shell, no effector.
//   - Input validation (CWE-20): allow-listed event kinds, names `[A-Za-z0-9._:-]{1,64}`, printable bounded text.
//   - Fail closed (CWE-703): a stored value of the wrong shape is an error (`damaged_trig`), never a default.
// Dependencies: ring (Ed25519, pinned in Cargo.toml), serde, serde_json; crate::body, crate::body_records.
// =============================================================================

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_records::{get_as, to_value, RecSet, RecordsView};

/// Records kind of the triggers (key `<event_kind>/<name>`).
pub const KIND: &str = "trig";
/// Records kind of the name index (key `<name>`).
pub const KIND_NAME: &str = "trig_name";
/// Records kind of the fire counters (key `<event_kind>/<name>`, value `[last_fired_ms, fire_count]`; NXDB-58.19b).
pub const KIND_FIRE: &str = "trig_fire";
/// Allowed event sources a trigger may watch (CWE-20), as nexus-embodb.
pub const EVENT_KINDS: &[&str] = &["atlas_state", "sound", "file", "task_done", "time"];
/// Minimum cooldown between two firings of one trigger (1 second), as nexus-embodb.
pub const MIN_INTERVAL_MS: i64 = 1_000;
/// Most triggers one body keeps, as nexus-embodb.
pub const MAX_TRIGGERS: usize = 1_000;

/// Signed payload: when a trigger fires and which ledger task it creates (the same fields, in the same order, as
/// nexus-embodb's `TriggerSpec`, so both serialise it to the same signed text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerSpec {
    pub name: String,
    pub event_kind: String,
    /// Exact key, `prefix*`, `*suffix`, or `*` (any key).
    pub match_pattern: String,
    pub task_title: String,
    pub task_check: Option<String>,
    pub task_max_tries: i64,
    pub min_interval_ms: i64,
    pub max_fires: Option<i64>,
    pub expires_ms: Option<i64>,
}

/// Ed25519-signed envelope around a [`TriggerSpec`] (`body_json` is the signed text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTrigger {
    pub body_json: String,
    pub public_key: String,
    pub signature: String,
}

/// A stored trigger as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriggerRecord {
    pub spec: TriggerSpec,
    pub enabled: bool,
    pub last_fired_ms: i64,
    pub fire_count: i64,
    pub public_key: String,
}

/// Outcome of one observed event: triggers fired (name, created task id), rate-limited, and expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TriggerEvalOutcome {
    pub fired: Vec<(String, u64)>,
    pub rate_limited: Vec<String>,
    pub skipped_expired: Vec<String>,
}

/// The stored value of one trigger (kind `trig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    body_json: String,
    /// Lower-case hex, as embodb stores it.
    public_key: String,
    signature: String,
    enabled: bool,
    last_fired_ms: i64,
    fire_count: i64,
    created_ms: i64,
}

/// The stored value of the name index (kind `trig_name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameIx {
    k: String,
}

/// `s` is 1..=`max` bytes without control characters (nexus-embodb `printable`).
fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Checks a trigger name: 1..=64 bytes of `[A-Za-z0-9._:-]`.
///
/// # Errors
/// `bad_trigger`.
pub fn check_name(s: &str) -> Result<(), String> {
    // SECURITY: allow-list; the name is part of a records key, so no `/` and no control characters (CWE-20).
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_trigger".into())
    }
}

/// Checks a spec as nexus-embodb `validate_spec` does (same order, same codes).
///
/// # Errors
/// `bad_trigger`, `bad_event_kind`.
fn validate_spec(spec: &TriggerSpec) -> Result<(), String> {
    check_name(&spec.name)?;
    if !EVENT_KINDS.contains(&spec.event_kind.as_str()) {
        return Err("bad_event_kind".into());
    }
    if !printable(&spec.match_pattern, 256) || !printable(&spec.task_title, 256) {
        return Err("bad_trigger".into());
    }
    if spec.task_check.as_deref().is_some_and(|c| !printable(c, 512)) {
        return Err("bad_trigger".into());
    }
    // SECURITY: bounded retries and a minimum cooldown, so one trigger cannot flood the ledger (CWE-770).
    if !(1..=20).contains(&spec.task_max_tries) || spec.min_interval_ms < MIN_INTERVAL_MS {
        return Err("bad_trigger".into());
    }
    if spec.max_fires.is_some_and(|m| m <= 0) {
        return Err("bad_trigger".into());
    }
    Ok(())
}

/// Hex text (either case, even length) to bytes, as the `hex` crate nexus-embodb uses decodes it.
fn unhex_any(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.chunks(2).map(|p| Some((nib(p[0])? << 4) | nib(p[1])?)).collect()
}

/// Signs a [`TriggerSpec`] with an Ed25519 key pair (the operator's tool; models never hold the key).
///
/// # Errors
/// As `validate_spec`: `bad_trigger`, `bad_event_kind`; `bad_value` if the spec cannot be encoded.
pub fn sign_trigger(key: &Ed25519KeyPair, spec: &TriggerSpec) -> Result<SignedTrigger, String> {
    validate_spec(spec)?;
    let body_json = serde_json::to_string(spec).map_err(|_| "bad_value".to_string())?;
    let sig = crate::partition::hex(key.sign(body_json.as_bytes()).as_ref());
    Ok(SignedTrigger {
        body_json,
        public_key: crate::sign::public_key_hex(key),
        signature: sig,
    })
}

/// Verifies trust and signature of an envelope and returns its checked spec (nexus-embodb `verify_signed`).
///
/// # Errors
/// `untrusted_publisher`, `bad_signature`, `bad_trigger`, `bad_event_kind`.
///
/// # Security
/// Trust is decided before any parsing of the body (deny by default, NIST AC-3); the signature covers the exact
/// body text, so a changed field fails (CWE-347); the body is parsed with `deny_unknown_fields` and re-validated.
fn verify_signed(t: &SignedTrigger, trusted_keys: &[String], own_key: Option<&str>) -> Result<TriggerSpec, String> {
    let pub_low = t.public_key.to_ascii_lowercase();
    let trusted = own_key.is_some_and(|o| o.eq_ignore_ascii_case(&pub_low))
        || trusted_keys.iter().any(|k| k.eq_ignore_ascii_case(&pub_low));
    if !trusted {
        return Err("untrusted_publisher".into());
    }
    let pk = unhex_any(&t.public_key).ok_or("bad_signature")?;
    let sig = unhex_any(&t.signature).ok_or("bad_signature")?;
    // SECURITY: Ed25519 verification of the signed text (NIST SI-7, CWE-345).
    UnparsedPublicKey::new(&ED25519, &pk)
        .verify(t.body_json.as_bytes(), &sig)
        .map_err(|_| "bad_signature".to_string())?;
    let spec: TriggerSpec = serde_json::from_str(&t.body_json).map_err(|_| "bad_trigger".to_string())?;
    validate_spec(&spec)?;
    Ok(spec)
}

/// `*` matches every key, `p*` a prefix, `*s` a suffix, anything else the exact key (as nexus-embodb).
fn pattern_matches(pattern: &str, event_key: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return event_key.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return event_key.ends_with(suffix);
    }
    pattern == event_key
}

fn trig_key(event_kind: &str, name: &str) -> String {
    format!("{event_kind}/{name}")
}

/// Reads a stored trigger, failing closed on a wrong shape.
fn stored(view: &dyn RecordsView, key: &str) -> Result<Option<Stored>, String> {
    get_as(view, KIND, key)
}

/// A trigger's `(last_fired_ms, fire_count)`: its `trig_fire` entry, else the envelope's own counters (a trigger
/// written before NXDB-58.19b, or never fired since).
///
/// # Errors
/// `damaged_trig` when the counters entry is not two non-negative integers (fail closed, CWE-703).
fn counters(view: &dyn RecordsView, key: &str, s: &Stored) -> Result<(i64, i64), String> {
    match get_as::<(i64, i64)>(view, KIND_FIRE, key)? {
        Some((last, n)) if last >= 0 && n >= 0 => Ok((last, n)),
        Some(_) => Err("damaged_trig".into()),
        None => Ok((s.last_fired_ms, s.fire_count)),
    }
}

/// Registers (or replaces) a signed trigger after verifying its signature and the trust list. A replaced trigger
/// starts again with no firings, as in nexus-embodb (`INSERT OR REPLACE`).
///
/// # Errors
/// `untrusted_publisher`, `bad_signature`, `bad_trigger`, `bad_event_kind`, `too_many_triggers`, `damaged_trig`,
/// `read_only`, journal errors.
///
/// # Security
/// Nothing is written unless the envelope verifies against a trusted key (CWE-345); the trigger cap bounds storage
/// (CWE-770); the change (trigger, name index, old entry of another event kind) is one journal record.
pub fn register(
    body: &mut Body,
    signed: &SignedTrigger,
    trusted_keys: &[String],
    own_key: Option<&str>,
) -> Result<(), String> {
    let spec = verify_signed(signed, trusted_keys, own_key)?;
    let now = crate::sign::now_ms().min(i64::MAX as u64) as i64;
    body.stores_change(|r| {
        let old: Option<NameIx> = get_as(r, KIND_NAME, &spec.name)?;
        if old.is_none() && r.count(KIND_NAME) >= MAX_TRIGGERS {
            return Err("too_many_triggers".into());
        }
        let mut sets = Vec::with_capacity(5);
        if let Some(o) = &old {
            if o.k != spec.event_kind {
                sets.push(RecSet::del(KIND, &trig_key(&o.k, &spec.name)));
            }
            // A replaced trigger starts with no firings: its counters go too (deleting an absent key is a no-op).
            sets.push(RecSet::del(KIND_FIRE, &trig_key(&o.k, &spec.name)));
        }
        let s = Stored {
            body_json: signed.body_json.clone(),
            public_key: signed.public_key.to_ascii_lowercase(),
            signature: signed.signature.clone(),
            enabled: true,
            last_fired_ms: 0,
            fire_count: 0,
            created_ms: now,
        };
        sets.push(RecSet::put(
            KIND,
            &trig_key(&spec.event_kind, &spec.name),
            to_value(&s)?,
        ));
        sets.push(RecSet::put(
            KIND_NAME,
            &spec.name,
            to_value(&NameIx {
                k: spec.event_kind.clone(),
            })?,
        ));
        Ok(((), sets))
    })
}

/// Lists every registered trigger, sorted by name (byte order, as SQLite's `ORDER BY name`).
///
/// # Errors
/// `damaged_trig`, `damaged_trig_name`, body decode errors.
pub fn list(body: &Body) -> Result<Vec<TriggerRecord>, String> {
    let r = body.stores()?;
    let mut out = Vec::new();
    for (name, v) in r.scan(KIND_NAME, "", MAX_TRIGGERS + 1) {
        let ix: NameIx = serde_json::from_value(v).map_err(|_| "damaged_trig_name".to_string())?;
        let s = stored(r, &trig_key(&ix.k, &name))?.ok_or("damaged_trig_name")?;
        // Fail closed: a stored body that does not parse is damage, not an empty spec.
        let spec: TriggerSpec = serde_json::from_str(&s.body_json).map_err(|_| "damaged_trig".to_string())?;
        let (last_fired_ms, fire_count) = counters(r, &trig_key(&ix.k, &name), &s)?;
        out.push(TriggerRecord {
            spec,
            enabled: s.enabled,
            last_fired_ms,
            fire_count,
            public_key: s.public_key,
        });
    }
    Ok(out)
}

/// Revokes (deletes) a trigger by name; true when one was removed.
///
/// # Errors
/// `bad_trigger`, `damaged_trig_name`, `read_only`, journal errors.
pub fn revoke(body: &mut Body, name: &str) -> Result<bool, String> {
    check_name(name)?;
    body.stores_change(|r| {
        let Some(ix) = get_as::<NameIx>(r, KIND_NAME, name)? else {
            return Ok((false, Vec::new()));
        };
        Ok((
            true,
            vec![
                RecSet::del(KIND, &trig_key(&ix.k, name)),
                RecSet::del(KIND_NAME, name),
                RecSet::del(KIND_FIRE, &trig_key(&ix.k, name)),
            ],
        ))
    })
}

/// Feeds one observed event `(event_kind, event_key)` at `now` (ms): every enabled trigger of that kind, in name
/// order, has its signature verified again, then its pattern, expiry, fire cap and cooldown checked; a trigger
/// that passes adds a pending task to the body's ledger and its firing is recorded.
///
/// # Errors
/// `bad_event`, `damaged_trig`, ledger errors of `task_add` (`bad_text`, `too_many_tasks`, ...), `read_only`,
/// journal errors. Triggers fired before an error keep their tasks and counters (as nexus-embodb).
///
/// # Security
/// A trigger whose stored signature no longer verifies, or whose key is no longer trusted, is skipped silently
/// (NIST SI-7); firing creates a ledger task only (least privilege, OWASP LLM06). Each firing is two journal
/// records, the task first and then the counters, the order nexus-embodb uses (a crash between them can at worst
/// fire that trigger once more; it can never act without a task).
pub fn evaluate_event(
    body: &mut Body,
    event_kind: &str,
    event_key: &str,
    now: i64,
    trusted_keys: &[String],
    own_key: Option<&str>,
) -> Result<TriggerEvalOutcome, String> {
    // SECURITY: allow-listed event kind, bounded printable key (CWE-20).
    if !EVENT_KINDS.contains(&event_kind) || !printable(event_key, 256) {
        return Err("bad_event".into());
    }
    let prefix = format!("{event_kind}/");
    let r = body.stores()?;
    let candidates: Vec<(String, Stored, (i64, i64))> = r
        .scan(KIND, &prefix, MAX_TRIGGERS + 1)
        .into_iter()
        .map(|(k, v)| {
            let s: Stored = serde_json::from_value(v).map_err(|_| "damaged_trig".to_string())?;
            let c = counters(r, &k, &s)?;
            Ok((k[prefix.len()..].to_string(), s, c))
        })
        .collect::<Result<_, String>>()?;
    let mut out = TriggerEvalOutcome::default();
    for (name, s, (last_fired_ms, fire_count)) in candidates {
        if !s.enabled {
            continue;
        }
        let signed = SignedTrigger {
            body_json: s.body_json.clone(),
            public_key: s.public_key.clone(),
            signature: s.signature.clone(),
        };
        let Ok(spec) = verify_signed(&signed, trusted_keys, own_key) else {
            // SECURITY: tampered or no longer trusted: never fire it (fail closed, as embodb).
            continue;
        };
        if !pattern_matches(&spec.match_pattern, event_key) {
            continue;
        }
        if spec.expires_ms.is_some_and(|exp| now >= exp) {
            out.skipped_expired.push(name);
            continue;
        }
        if spec.max_fires.is_some_and(|max| fire_count >= max) {
            out.rate_limited.push(name);
            continue;
        }
        if last_fired_ms > 0 && now.saturating_sub(last_fired_ms) < spec.min_interval_ms {
            out.rate_limited.push(name);
            continue;
        }
        // task_max_tries was validated to 1..=20, so the conversion cannot fail.
        let tries = u32::try_from(spec.task_max_tries).map_err(|_| "bad_trigger".to_string())?;
        let task_id = body.task_add(None, &spec.task_title, spec.task_check.as_deref(), tries)?;
        let key = trig_key(event_kind, &name);
        // NXDB-58.19b: only the counters entry changes (tens of bytes), read again inside the change so a
        // concurrent reader-decide-writer can never lose a firing; the trigger must still exist.
        body.stores_change(|r| {
            let cur = stored(r, &key)?.ok_or("damaged_trig")?;
            let (_, n) = counters(r, &key, &cur)?;
            Ok((
                (),
                vec![RecSet::put(
                    KIND_FIRE,
                    &key,
                    serde_json::json!([now, n.saturating_add(1)]),
                )],
            ))
        })?;
        out.fired.push((name, task_id));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_records::RecordsView;
    use ring::rand::SystemRandom;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-prosp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn spec() -> TriggerSpec {
        TriggerSpec {
            name: "build-failed-hook".into(),
            event_kind: "file".into(),
            match_pattern: "logs/build-*".into(),
            task_title: "Inspect build error log".into(),
            task_check: Some("cargo check".into()),
            task_max_tries: 3,
            min_interval_ms: 5_000,
            max_fires: Some(2),
            expires_ms: None,
        }
    }

    /// Mirror of nexus-embodb `emb19_prospective_signed_triggers_and_rate_limits`, plus a reopen.
    #[test]
    fn emb19_signed_triggers_and_rate_limits_and_reopen() {
        let d = tmp("emb19");
        let mut b = Body::create(&d).unwrap();
        let key = keypair();
        let pub_hex = crate::sign::public_key_hex(&key);
        let other = keypair();
        let signed = sign_trigger(&key, &spec()).unwrap();
        assert_eq!(
            register(&mut b, &signed, &[crate::sign::public_key_hex(&other)], None).unwrap_err(),
            "untrusted_publisher"
        );
        let mut tampered = signed.clone();
        tampered.body_json = tampered.body_json.replace("cargo check", "evil");
        assert_eq!(
            register(&mut b, &tampered, std::slice::from_ref(&pub_hex), None).unwrap_err(),
            "bad_signature"
        );
        register(&mut b, &signed, std::slice::from_ref(&pub_hex), None).unwrap();
        let t = [pub_hex.clone()];
        let o1 = evaluate_event(&mut b, "file", "logs/build-1.err", 10_000, &t, None).unwrap();
        assert_eq!(o1.fired.len(), 1);
        let o2 = evaluate_event(&mut b, "file", "logs/build-2.err", 12_000, &t, None).unwrap();
        assert!(o2.fired.is_empty());
        assert_eq!(o2.rate_limited, vec!["build-failed-hook".to_string()]);
        let o3 = evaluate_event(&mut b, "file", "logs/build-3.err", 16_000, &t, None).unwrap();
        assert_eq!(o3.fired.len(), 1);
        let o4 = evaluate_event(&mut b, "file", "logs/build-4.err", 25_000, &t, None).unwrap();
        assert!(o4.fired.is_empty());
        assert_eq!(o4.rate_limited, vec!["build-failed-hook".to_string()]);
        // The fired tasks are pending tasks of the same body's ledger.
        let (id1, id3) = (o1.fired[0].1, o3.fired[0].1);
        assert_ne!(id1, id3);
        assert_eq!(b.ledger().unwrap().get(id1).unwrap().title, "Inspect build error log");
        drop(b);
        let r = Body::open(&d).unwrap();
        let l = list(&r).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].fire_count, l[0].last_fired_ms), (2, 16_000));
        assert_eq!(l[0].public_key, pub_hex);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn patterns_expiry_revoke_replace_and_own_key() {
        let d = tmp("misc");
        let mut b = Body::create(&d).unwrap();
        let key = keypair();
        let own = crate::sign::public_key_hex(&key);
        let mut s = spec();
        s.name = "a".into();
        s.match_pattern = "*.wav".into();
        s.event_kind = "sound".into();
        s.expires_ms = Some(50_000);
        s.max_fires = None;
        register(
            &mut b,
            &sign_trigger(&key, &s).unwrap(),
            &[],
            Some(&own.to_ascii_uppercase()),
        )
        .unwrap();
        let o = evaluate_event(&mut b, "sound", "door.wav", 1_000, &[], Some(&own)).unwrap();
        assert_eq!(o.fired.len(), 1);
        assert!(evaluate_event(&mut b, "sound", "door.mp3", 9_000, &[], Some(&own)).unwrap() == Default::default());
        let o = evaluate_event(&mut b, "sound", "x.wav", 60_000, &[], Some(&own)).unwrap();
        assert_eq!(o.skipped_expired, vec!["a".to_string()]);
        // A key no longer trusted: the stored trigger is skipped silently.
        assert_eq!(
            evaluate_event(&mut b, "sound", "x.wav", 30_000, &[], None).unwrap(),
            Default::default()
        );
        // Replace under another event kind: the old entry goes, counters restart.
        s.event_kind = "time".into();
        s.match_pattern = "*".into();
        s.expires_ms = None;
        register(
            &mut b,
            &sign_trigger(&key, &s).unwrap(),
            std::slice::from_ref(&own),
            None,
        )
        .unwrap();
        assert_eq!(b.stores().unwrap().count(KIND), 1);
        let l = list(&b).unwrap();
        assert_eq!((l[0].spec.event_kind.as_str(), l[0].fire_count), ("time", 0));
        assert!(revoke(&mut b, "a").unwrap());
        assert!(!revoke(&mut b, "a").unwrap());
        assert_eq!(revoke(&mut b, "a/b").unwrap_err(), "bad_trigger");
        assert!(list(&b).unwrap().is_empty());
        assert_eq!(b.stores().unwrap().count(KIND_NAME), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.19b: a firing journals only the small counters entry; a replace under the same event kind and a
    /// revoke drop it; a trigger written before 58.19b keeps counting from its envelope's counters.
    #[test]
    fn fire_counters_live_in_their_own_small_entry() {
        let d = tmp("fire");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let key = keypair();
        let t = [crate::sign::public_key_hex(&key)];
        let mut sp = spec();
        sp.max_fires = None;
        sp.min_interval_ms = 1_000;
        register(&mut b, &sign_trigger(&key, &sp).unwrap(), &t, None).unwrap();
        let journal_bytes = |d: &std::path::Path| -> u64 {
            std::fs::read_dir(d)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".journal"))
                .map(|e| e.metadata().unwrap().len())
                .sum()
        };
        evaluate_event(&mut b, "file", "logs/build-0", 10_000, &t, None).unwrap();
        let before = journal_bytes(&d);
        // The counters record alone (the task record is the ledger's): measure one more firing's counters by
        // writing the same change the firing writes.
        let k = trig_key("file", &sp.name);
        b.stores_write(vec![RecSet::put(KIND_FIRE, &k, serde_json::json!([20_000, 2]))])
            .unwrap();
        let counters_bytes = journal_bytes(&d) - before;
        assert!(counters_bytes < 200, "{counters_bytes}");
        let envelope = b.stores().unwrap().get(KIND, &k).unwrap().to_string().len() as u64;
        assert!(
            counters_bytes * 3 < envelope + 100,
            "{counters_bytes} vs envelope {envelope}"
        );
        let o = evaluate_event(&mut b, "file", "logs/build-3", 30_000, &t, None).unwrap();
        assert_eq!(o.fired.len(), 1);
        assert_eq!(
            (list(&b).unwrap()[0].fire_count, list(&b).unwrap()[0].last_fired_ms),
            (3, 30_000)
        );
        // Replace under the same event kind: counters restart.
        register(&mut b, &sign_trigger(&key, &sp).unwrap(), &t, None).unwrap();
        assert_eq!(
            (list(&b).unwrap()[0].fire_count, b.stores().unwrap().count(KIND_FIRE)),
            (0, 0)
        );
        // A trigger written before 58.19b (counters in the envelope, no counters entry).
        let mut legacy: Stored = stored(b.stores().unwrap(), &k).unwrap().unwrap();
        legacy.fire_count = 5;
        legacy.last_fired_ms = 40_000;
        b.stores_write(vec![RecSet::put(KIND, &k, to_value(&legacy).unwrap())])
            .unwrap();
        assert_eq!(list(&b).unwrap()[0].fire_count, 5);
        assert_eq!(
            evaluate_event(&mut b, "file", "logs/build-9", 40_500, &t, None)
                .unwrap()
                .rate_limited,
            vec![sp.name.clone()]
        );
        evaluate_event(&mut b, "file", "logs/build-9", 41_000, &t, None).unwrap();
        assert_eq!(list(&b).unwrap()[0].fire_count, 6);
        // A damaged counters entry fails closed; revoke removes the entry.
        b.stores_write(vec![RecSet::put(KIND_FIRE, &k, serde_json::json!([-1, 2]))])
            .unwrap();
        assert_eq!(list(&b).unwrap_err(), "damaged_trig");
        b.stores_write(vec![RecSet::put(KIND_FIRE, &k, serde_json::json!("x"))])
            .unwrap();
        assert_eq!(list(&b).unwrap_err(), "damaged_trig_fire");
        assert!(revoke(&mut b, &sp.name).unwrap());
        assert_eq!(b.stores().unwrap().count(KIND_FIRE), 0);
        drop(b);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Malicious inputs: bad specs, bad events, a forged stored signature, junk hex; nothing written on refusal.
    #[test]
    fn malicious_inputs_are_refused() {
        let d = tmp("evil");
        let mut b = Body::create(&d).unwrap();
        let key = keypair();
        let pk = crate::sign::public_key_hex(&key);
        let bad = |f: &dyn Fn(&mut TriggerSpec)| {
            let mut s = spec();
            f(&mut s);
            sign_trigger(&key, &s).unwrap_err()
        };
        assert_eq!(bad(&|s| s.name = "../x".into()), "bad_trigger");
        assert_eq!(bad(&|s| s.name = "x".repeat(65)), "bad_trigger");
        assert_eq!(bad(&|s| s.event_kind = "shell".into()), "bad_event_kind");
        assert_eq!(bad(&|s| s.task_title = "a\u{1b}[2J".into()), "bad_trigger");
        assert_eq!(bad(&|s| s.task_check = Some("x".repeat(513))), "bad_trigger");
        assert_eq!(bad(&|s| s.task_max_tries = 0), "bad_trigger");
        assert_eq!(bad(&|s| s.task_max_tries = 21), "bad_trigger");
        assert_eq!(bad(&|s| s.min_interval_ms = 999), "bad_trigger");
        assert_eq!(bad(&|s| s.max_fires = Some(0)), "bad_trigger");
        let signed = sign_trigger(&key, &spec()).unwrap();
        let mut junk = signed.clone();
        junk.signature = "zz".into();
        assert_eq!(
            register(&mut b, &junk, std::slice::from_ref(&pk), None).unwrap_err(),
            "bad_signature"
        );
        let mut extra = signed.clone();
        extra.body_json = extra.body_json.replacen('{', "{\"evil\":1,", 1);
        assert_eq!(
            register(&mut b, &extra, std::slice::from_ref(&pk), None).unwrap_err(),
            "bad_signature"
        );
        assert_eq!(b.status().unwrap().seq, 0, "refusals write nothing");
        let t = [pk.clone()];
        assert_eq!(
            evaluate_event(&mut b, "shell", "x", 1, &t, None).unwrap_err(),
            "bad_event"
        );
        assert_eq!(
            evaluate_event(&mut b, "file", "", 1, &t, None).unwrap_err(),
            "bad_event"
        );
        assert_eq!(
            evaluate_event(&mut b, "file", "a\nb", 1, &t, None).unwrap_err(),
            "bad_event"
        );
        assert_eq!(
            evaluate_event(&mut b, "file", &"x".repeat(257), 1, &t, None).unwrap_err(),
            "bad_event"
        );
        // A stored trigger whose body was changed behind the signature is never fired.
        register(&mut b, &signed, &t, None).unwrap();
        let k = trig_key("file", "build-failed-hook");
        let mut s: Stored = get_as(b.stores().unwrap(), KIND, &k).unwrap().unwrap();
        s.body_json = s.body_json.replace("Inspect", "Delete");
        b.stores_write(vec![RecSet::put(KIND, &k, to_value(&s).unwrap())])
            .unwrap();
        let o = evaluate_event(&mut b, "file", "logs/build-1", 10_000, &t, None).unwrap();
        assert!(o.fired.is_empty());
        assert!(b.ledger().unwrap().list().is_empty());
        // A stored value of the wrong shape fails closed.
        b.stores_write(vec![RecSet::put(KIND, &k, serde_json::json!({"x": 1}))])
            .unwrap();
        assert_eq!(
            evaluate_event(&mut b, "file", "logs/build-1", 10_000, &t, None).unwrap_err(),
            "damaged_trig"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn trigger_cap_is_enforced() {
        let d = tmp("cap");
        let mut b = Body::create(&d).unwrap();
        let key = keypair();
        let pk = crate::sign::public_key_hex(&key);
        // Fill the name index directly to the cap (cheaper than 1,000 signatures); a new name is then refused.
        let mut sets = Vec::new();
        for i in 0..MAX_TRIGGERS {
            sets.push(RecSet::put(
                KIND_NAME,
                &format!("n{i:04}"),
                serde_json::json!({"k": "time"}),
            ));
            if sets.len() == 64 {
                b.stores_write(std::mem::take(&mut sets)).unwrap();
            }
        }
        b.stores_write(sets).unwrap();
        assert_eq!(
            register(&mut b, &sign_trigger(&key, &spec()).unwrap(), &[pk], None).unwrap_err(),
            "too_many_triggers"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

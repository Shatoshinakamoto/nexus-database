// =============================================================================
// File: crates/nxdb/src/body_records.rs
// Purpose: NXDB-58.0c (plan section 2.16, waves 2-3): the body's *records* faculty, one keyed store that the
//          smaller embodied stores carried over from nexus-embodb (preferences, affordances, prospective triggers,
//          effector ladder, receipts, vault entries, sagas, document twins, world atlas, episodes, voice, ...) keep
//          their entries in. Each store is a *kind*; an entry is (kind, key) -> one JSON value. A store module
//          (`body_<kind>.rs`) reads entries through [`RecordsView`] and answers a change as a list of [`RecSet`]
//          (set or remove); the body writes the whole list as ONE hash-chained journal record (`rec`), so a change
//          that touches several entries is all-or-nothing, is verified with the rest of the body and can be read as
//          of any past moment (`history --at`). Store modules never touch the journal, the checkpoint or the disk.
// Inputs:  kinds, keys and values from store modules (which validate their own inputs first) and, on replay,
//          from the journal / checkpoint (hash-checked bytes, but treated as UNTRUSTED shapes again here).
// Outputs: entries (JSON values) for store modules.
// Security controls:
//   - Input validation (CWE-20): kinds are 1..32 bytes of [a-z0-9_] starting with a letter; keys 1..512 bytes
//     without control characters; values are JSON of at most 16 KiB in canonical form (the text serde_json writes
//     for the parsed value), checked on write, on replay and on checkpoint load. A store module re-checks the
//     shape of every value it reads (fail closed: a bad value is an error, never a default).
//   - Bounds (CWE-400, CWE-770): <= 500,000 entries per body, <= 64 sets per record, <= 32 KiB per journal record
//     (the body's own cap).
//   - Integrity (NIST SI-7): entries live only in the journal and the chunk-verified checkpoint.
// Dependencies: serde, serde_json (pinned in Cargo.toml).
// =============================================================================

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Longest kind name (bytes).
pub const MAX_KIND_BYTES: usize = 32;
/// Longest entry key (bytes).
pub const MAX_KEY_BYTES: usize = 512;
/// Longest entry value (bytes of canonical JSON).
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
/// Most entries one body keeps (all kinds together).
pub const MAX_ENTRIES: usize = 500_000;
/// Most sets one change (one journal record) carries. 128 so a vault fill of 64 distinct handles (one rate record
/// each plus the use log) is still one record; a record line stays bounded (128 x 16 KiB worst case).
pub const MAX_SETS: usize = 128;
/// Longest checkpoint key: `<kind>\n<key>`.
pub(crate) const MAX_MAP_KEY_BYTES: usize = MAX_KIND_BYTES + 1 + MAX_KEY_BYTES;

/// One entry change: set `(kind, key)` to `v`, or remove it when `v` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecSet {
    pub kind: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<serde_json::Value>,
}

impl RecSet {
    /// Sets `(kind, key)` to `v`.
    pub fn put(kind: &str, key: &str, v: serde_json::Value) -> RecSet {
        RecSet {
            kind: kind.to_string(),
            key: key.to_string(),
            v: Some(v),
        }
    }

    /// Removes `(kind, key)`.
    pub fn del(kind: &str, key: &str) -> RecSet {
        RecSet {
            kind: kind.to_string(),
            key: key.to_string(),
            v: None,
        }
    }
}

/// Read access a store module gets: entries of one or more kinds as they stand.
pub trait RecordsView {
    /// The value of `(kind, key)`, parsed.
    fn get(&self, kind: &str, key: &str) -> Option<serde_json::Value>;
    /// `(key, value)` of every entry of `kind` whose key starts with `prefix`, in key order (at most `limit`).
    fn scan(&self, kind: &str, prefix: &str, limit: usize) -> Vec<(String, serde_json::Value)>;
    /// Entries of `kind`.
    fn count(&self, kind: &str) -> usize;
}

/// The records faculty: `<kind>\n<key>` -> canonical JSON text.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Records {
    pub(crate) map: BTreeMap<String, String>,
}

/// Checks a kind name.
///
/// # Errors
/// `bad_kind`.
pub fn check_kind(kind: &str) -> Result<(), String> {
    let b = kind.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_KIND_BYTES
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_');
    if ok {
        Ok(())
    } else {
        Err("bad_kind".into())
    }
}

/// Checks an entry key.
///
/// # Errors
/// `bad_key`.
pub fn check_key(key: &str) -> Result<(), String> {
    // SECURITY: no control characters (CWE-117 when a key is printed, CWE-20), bounded (CWE-400).
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
        return Err("bad_key".into());
    }
    Ok(())
}

/// The canonical text of a value, checked against the size cap.
///
/// # Errors
/// `null_value` (a put of JSON `null` would replay from the journal as a delete, because the op's `v` field is an
/// `Option`; store modules mark presence with `true` or a number instead), `value_too_large`.
pub fn value_text(v: &serde_json::Value) -> Result<String, String> {
    // SECURITY: one meaning per journal record (NIST SI-7): `{"v":null}` must not be read back as a delete.
    if v.is_null() {
        return Err("null_value".into());
    }
    let t = serde_json::to_string(v).map_err(|_| "bad_value".to_string())?;
    if t.len() > MAX_VALUE_BYTES {
        return Err("value_too_large".into());
    }
    Ok(t)
}

/// Whether two values are the same except for the last bits of fractional numbers.
///
/// SECURITY: whole numbers, texts, names and the shape must be equal; two fractions may be at most two steps of the
/// 64-bit format apart, so no changed value passes as a rounding (NIST SI-7).
fn equal_but_rounding(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.is_f64() && y.is_f64() => match (x.as_f64(), y.as_f64()) {
            (Some(x), Some(y)) => {
                x.is_sign_negative() == y.is_sign_negative() && x.to_bits().abs_diff(y.to_bits()) <= 2
            }
            _ => false,
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| equal_but_rounding(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| equal_but_rounding(v, w)))
        }
        _ => a == b,
    }
}

fn map_key(kind: &str, key: &str) -> String {
    format!("{kind}\n{key}")
}

impl Records {
    /// Builds the faculty from checkpoint entries, checking every key and value again.
    ///
    /// # Errors
    /// A message naming the bad entry.
    pub(crate) fn from_checkpoint(map: BTreeMap<String, String>) -> Result<Records, String> {
        if map.len() > MAX_ENTRIES {
            return Err("records checkpoint above the cap".into());
        }
        for (k, v) in &map {
            let (kind, key) = k.split_once('\n').ok_or("records checkpoint: bad key")?;
            check_kind(kind)
                .and_then(|()| check_key(key))
                .map_err(|_| "records checkpoint: bad key")?;
            let parsed: serde_json::Value = serde_json::from_str(v).map_err(|_| "records checkpoint: bad value")?;
            // SECURITY: one spelling per value, so equal states serialise to equal bytes.
            if value_text(&parsed).ok().as_deref() != Some(v.as_str()) {
                return Err("records checkpoint: bad value".into());
            }
        }
        Ok(Records { map })
    }

    /// Checks a change against the faculty without applying it.
    ///
    /// # Errors
    /// `bad_kind`, `bad_key`, `value_too_large`, `empty_change`, `too_many_sets`, `too_many_records`.
    pub fn check(&self, sets: &[RecSet]) -> Result<(), String> {
        if sets.is_empty() {
            return Err("empty_change".into());
        }
        if sets.len() > MAX_SETS {
            return Err("too_many_sets".into());
        }
        let mut grow = 0usize;
        for s in sets {
            check_kind(&s.kind)?;
            check_key(&s.key)?;
            if let Some(v) = &s.v {
                value_text(v)?;
                grow += usize::from(!self.map.contains_key(&map_key(&s.kind, &s.key)));
            }
        }
        if self.map.len() + grow > MAX_ENTRIES {
            return Err("too_many_records".into());
        }
        Ok(())
    }

    /// Applies a change (checked again: a replayed record gets the same rules as a new one).
    ///
    /// # Errors
    /// As [`Records::check`].
    pub(crate) fn apply(&mut self, sets: &[RecSet]) -> Result<(), String> {
        self.check(sets)?;
        for s in sets {
            let k = map_key(&s.kind, &s.key);
            match &s.v {
                Some(v) => {
                    self.map.insert(k, value_text(v)?);
                }
                None => {
                    self.map.remove(&k);
                }
            }
        }
        Ok(())
    }

    /// Entries of `kind` whose key starts with `prefix`, in key order, as (key, canonical JSON text) borrowed from
    /// the faculty: a hot reader decodes the text straight into its own type (no `serde_json::Value` copy).
    pub fn scan_text<'a>(&'a self, kind: &str, prefix: &str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        let from = map_key(kind, prefix);
        let skip = kind.len() + 1;
        self.map
            .range(from.clone()..)
            .take_while(move |(k, _)| k.starts_with(&from))
            .map(move |(k, v)| (&k[skip..], v.as_str()))
    }

    /// The canonical JSON text of one entry, borrowed (a hot reader decodes it straight into its own type).
    pub fn get_text(&self, kind: &str, key: &str) -> Option<&str> {
        self.map.get(&map_key(kind, key)).map(String::as_str)
    }

    /// How many values of `self` and `other` differ only in the last bits of a fractional number; `None` when they
    /// differ in anything else.
    ///
    /// Until 2026-12-26 the JSON reader could be off by the last bit of a long fraction. A body that such a program opened
    /// and folded holds the number as it was read then, and the journal holds it as it was written. Both are the same
    /// value for every use, so `verify` counts them instead of calling the body damaged.
    pub(crate) fn differ_by_rounding(&self, other: &Records) -> Option<u64> {
        if self.map.len() != other.map.len() {
            return None;
        }
        let mut n = 0;
        for ((ka, a), (kb, b)) in self.map.iter().zip(&other.map) {
            if ka != kb {
                return None;
            }
            if a != b {
                let (a, b) = (serde_json::from_str(a).ok()?, serde_json::from_str(b).ok()?);
                if !equal_but_rounding(&a, &b) {
                    return None;
                }
                n += 1;
            }
        }
        Some(n)
    }

    /// Entries of every kind.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Kinds with entries, and how many each has.
    pub fn kinds(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for k in self.map.keys() {
            if let Some((kind, _)) = k.split_once('\n') {
                *m.entry(kind.to_string()).or_insert(0) += 1;
            }
        }
        m
    }
}

impl RecordsView for Records {
    fn get(&self, kind: &str, key: &str) -> Option<serde_json::Value> {
        self.map
            .get(&map_key(kind, key))
            .and_then(|t| serde_json::from_str(t).ok())
    }

    fn scan(&self, kind: &str, prefix: &str, limit: usize) -> Vec<(String, serde_json::Value)> {
        let from = map_key(kind, prefix);
        self.map
            .range(from.clone()..)
            .take_while(|(k, _)| k.starts_with(&from))
            .take(limit)
            .filter_map(|(k, v)| {
                let key = k.split_once('\n')?.1.to_string();
                Some((key, serde_json::from_str(v).ok()?))
            })
            .collect()
    }

    fn count(&self, kind: &str) -> usize {
        let from = map_key(kind, "");
        self.map
            .range(from.clone()..)
            .take_while(|(k, _)| k.starts_with(&from))
            .count()
    }
}

/// A view of `base` with `pending` sets applied on top (a store module that makes several changes in one call
/// reads its own earlier sets).
pub struct Overlay<'a, V: RecordsView + ?Sized> {
    pub base: &'a V,
    pub pending: &'a [RecSet],
}

impl<V: RecordsView + ?Sized> RecordsView for Overlay<'_, V> {
    fn get(&self, kind: &str, key: &str) -> Option<serde_json::Value> {
        match self.pending.iter().rev().find(|s| s.kind == kind && s.key == key) {
            Some(s) => s.v.clone(),
            None => self.base.get(kind, key),
        }
    }

    fn scan(&self, kind: &str, prefix: &str, limit: usize) -> Vec<(String, serde_json::Value)> {
        let mut m: BTreeMap<String, Option<serde_json::Value>> = self
            .base
            .scan(kind, prefix, usize::MAX)
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect();
        for s in self
            .pending
            .iter()
            .filter(|s| s.kind == kind && s.key.starts_with(prefix))
        {
            m.insert(s.key.clone(), s.v.clone());
        }
        m.into_iter().filter_map(|(k, v)| Some((k, v?))).take(limit).collect()
    }

    fn count(&self, kind: &str) -> usize {
        self.scan(kind, "", usize::MAX).len()
    }
}

/// Reads a value of a store as `T`, refusing a stored value of the wrong shape (fail closed).
///
/// # Errors
/// `damaged_<kind>` when the stored value does not decode.
pub fn get_as<T: serde::de::DeserializeOwned>(
    view: &dyn RecordsView,
    kind: &str,
    key: &str,
) -> Result<Option<T>, String> {
    match view.get(kind, key) {
        None => Ok(None),
        Some(v) => serde_json::from_value(v)
            .map(Some)
            .map_err(|_| format!("damaged_{kind}")),
    }
}

/// A value of a store as JSON for a [`RecSet`].
///
/// # Errors
/// `bad_value`.
pub fn to_value<T: Serialize>(v: &T) -> Result<serde_json::Value, String> {
    serde_json::to_value(v).map_err(|_| "bad_value".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_apply_check_and_scan() {
        let mut r = Records::default();
        assert_eq!(
            r.check(&[RecSet::put("pref", "k", serde_json::Value::Null)]),
            Err("null_value".into()),
            "a null put would replay as a delete"
        );
        r.apply(&[
            RecSet::put("pref", "mail/a", serde_json::json!({"x": 1})),
            RecSet::put("pref", "mail/b", serde_json::json!(2)),
            RecSet::put("aff", "k", serde_json::json!("v")),
        ])
        .unwrap();
        assert_eq!(r.count("pref"), 2);
        assert_eq!(r.scan("pref", "mail/", 10).len(), 2);
        assert_eq!(r.get("aff", "k"), Some(serde_json::json!("v")));
        r.apply(&[RecSet::del("pref", "mail/a")]).unwrap();
        assert_eq!(r.count("pref"), 1);
        for bad in [
            RecSet::put("Pref", "k", serde_json::json!(1)),
            RecSet::put("", "k", serde_json::json!(1)),
            RecSet::put("pref", "", serde_json::json!(1)),
            RecSet::put("pref", "a\nb", serde_json::json!(1)),
            RecSet::put("pref", "k", serde_json::json!("x".repeat(MAX_VALUE_BYTES))),
        ] {
            assert!(r.apply(&[bad]).is_err());
        }
        assert_eq!(r.apply(&[]), Err("empty_change".into()));
        // Checkpoint round trip, and a non-canonical value refused.
        assert_eq!(Records::from_checkpoint(r.map.clone()).unwrap(), r);
        let mut m = r.map.clone();
        m.insert("aff\nk".into(), "{ \"a\":1}".into());
        assert!(Records::from_checkpoint(m).is_err());
        // An overlay reads its own pending sets.
        let p = [
            RecSet::put("pref", "mail/c", serde_json::json!(3)),
            RecSet::del("pref", "mail/b"),
        ];
        let o = Overlay { base: &r, pending: &p };
        assert_eq!(
            o.scan("pref", "", 10).into_iter().map(|x| x.0).collect::<Vec<_>>(),
            ["mail/c"]
        );
    }

    /// Fractions are read back exactly, and only a difference in their last bits counts as a rounding.
    #[test]
    fn fractions_are_read_back_exactly() {
        let mut x = 0.123_456_789_f64;
        for i in 0..20_000 {
            x = 3.7 * x * (1.0 - x);
            let y = if i % 2 == 0 { x } else { x * 1e-9 };
            let t = serde_json::to_string(&y).unwrap();
            assert_eq!(serde_json::from_str::<f64>(&t).unwrap().to_bits(), y.to_bits(), "{t}");
        }
        let with = |v: serde_json::Value| {
            let mut r = Records::default();
            r.apply(&[RecSet::put("aff", "k", v)]).unwrap();
            r
        };
        let next = |v: f64, n: u64| f64::from_bits(v.to_bits() + n);
        let a = with(serde_json::json!({"n": 3, "s": [0.7, "t"]}));
        let near = with(serde_json::json!({"n": 3, "s": [next(0.7, 1), "t"]}));
        assert_eq!(a.differ_by_rounding(&a), Some(0));
        assert_eq!(a.differ_by_rounding(&near), Some(1));
        for other in [
            serde_json::json!({"n": 3, "s": [next(0.7, 9), "t"]}),
            serde_json::json!({"n": 4, "s": [0.7, "t"]}),
            serde_json::json!({"n": 3, "s": [0.7, "u"]}),
            serde_json::json!({"n": 3, "s": [0.7]}),
            serde_json::json!({"n": 3, "s": [-0.7, "t"]}),
        ] {
            assert_eq!(a.differ_by_rounding(&with(other)), None);
        }
        assert_eq!(a.differ_by_rounding(&Records::default()), None);
    }

    #[test]
    fn nxdb58_waves2_to_4_generic_faculties_round_trip() {
        // Security: canonical JSON round-trip with bounded key/kind lengths via Records.
        let kinds = [
            "episode",
            "voice",
            "sound",
            "vault",
            "saga",
            "prospective",
            "affordance",
            "rehearsal",
            "pref",
            "receipt",
            "effector",
            "doctwin",
            "demo",
            "world_atlas",
            "vocal",
            "body_schema",
            "curiosity",
            "turn_taking",
        ];
        let mut r = Records::default();
        for (idx, kind) in kinds.iter().enumerate() {
            let key = format!("wave/{idx:02}");
            r.apply(&[RecSet::put(kind, &key, serde_json::json!({ "kind": kind, "seq": idx }))])
                .unwrap();
        }
        let loaded = Records::from_checkpoint(r.map.clone()).unwrap();
        for (idx, kind) in kinds.iter().enumerate() {
            let scanned = loaded.scan(kind, "wave/", 10);
            assert_eq!(scanned.len(), 1, "missing kind {kind}");
            assert_eq!(scanned[0].0, format!("wave/{idx:02}"));
            assert_eq!(scanned[0].1["seq"], idx);
        }
    }
}

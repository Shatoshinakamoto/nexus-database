// =============================================================================
// named_json.rs - reads JSON records in which every struct is written with its field names (NXDB-100)
//
// Purpose: serde also reads a struct from a bare list in field order: `["a", 1]` in place of `{"name": "a", "n": 1}`.
//          The readers of the other programs (Go, JavaScript) refuse such a text. One signed record would then count
//          here and be refused there. This reader takes objects only, at every depth.
// Inputs:  the bytes of a record that another computer sent (UNTRUSTED), already under the caller's size limit.
// Outputs: the typed record, or serde_json's error.
// Security controls:
//   - CWE-436 (two readers understand one text differently) and CWE-20: one accepted form per record.
//   - CWE-400: nothing is buffered, so a large segment costs no more memory than with serde_json; its depth limit
//     (128) holds here too.
// Limit:   an enum that serde buffers first (`#[serde(tag = ...)]`) hides its fields from this reader: its caller reads
//          the structs in it once more (`serve_embodied::Event`).
// Dependencies: serde, serde_json (both pinned, already used for every record).
// =============================================================================

//! Strict reading of JSON records: structs from objects only.

use std::fmt;

use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::forward_to_deserialize_any;

/// Reads one record. `b` holds exactly one JSON value.
///
/// # Errors
/// As [`serde_json::from_slice`], and when a struct, at any depth, is written as a list.
///
/// # Security
/// See the file header.
pub(crate) fn read<T: DeserializeOwned>(b: &[u8]) -> serde_json::Result<T> {
    let mut d = serde_json::Deserializer::from_slice(b);
    let t = T::deserialize(Named(&mut d))?;
    d.end()?;
    Ok(t)
}

/// A deserializer that asks for a map where the type asks for a struct, and hands itself on to every part.
struct Named<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Named<D> {
    type Error = D::Error;

    // SECURITY: the one difference to the wrapped reader. A map is read from `{` only (CWE-436).
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_map(Parts(v))
    }

    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_any(Parts(v))
    }

    // JSON says these three only when they are asked for: `null` or a value, the value itself, and a variant's name.
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_option(Parts(v))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, v: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_newtype_struct(name, Parts(v))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_enum(name, variants, v)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple
        tuple_struct map identifier ignored_any
    }
}

/// Hands the parts of a value (list items, map values, the inside of an option) to [`Named`]; plain values pass.
struct Parts<T>(T);

/// Passes plain values on unchanged.
macro_rules! plain {
    ($($f:ident: $t:ty),*) => {
        $(fn $f<E: serde::de::Error>(self, x: $t) -> Result<Self::Value, E> { self.0.$f(x) })*
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Parts<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }

    plain!(visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64, visit_str: &str,
           visit_borrowed_str: &'de str, visit_string: String);

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_none()
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.visit_some(Named(d))
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.visit_newtype_struct(Named(d))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(Parts(a))
    }

    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(Parts(a))
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Parts<A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>, A::Error> {
        self.0.next_element_seed(Parts(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Parts<A> {
    type Error = A::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>, A::Error> {
        self.0.next_key_seed(seed)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        self.0.next_value_seed(Parts(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Parts<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(Named(d))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use serde::{Deserialize, Serialize};
    use serde_json::{json, Value};

    use super::*;

    /// Every form of `v` in which one object is replaced by the list of its values, in the order of `v`'s text.
    fn listed(v: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        match v {
            Value::Object(m) => {
                out.push(Value::Array(m.values().cloned().collect()));
                for (k, x) in m {
                    for l in listed(x) {
                        let mut m = m.clone();
                        m.insert(k.clone(), l);
                        out.push(Value::Object(m));
                    }
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    for l in listed(x) {
                        let mut a = a.clone();
                        a[i] = l;
                        out.push(Value::Array(a));
                    }
                }
            }
            _ => {}
        }
        out
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        a: f64,
        b: Option<Box<Inner>>,
    }

    /// Fields in alphabetical order, so that a list of an object's values is in field order as serde wants it.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Outer {
        flag: bool,
        inner: Vec<Inner>,
        many: std::collections::BTreeMap<String, Inner>,
        maybe: Option<String>,
        n: i64,
        pairs: Vec<(u32, String)>,
        small: u8,
    }

    fn outer() -> Outer {
        let i = |a, b| Inner { a, b };
        Outer {
            flag: true,
            inner: vec![i(1.0, Some(Box::new(i(-2.5, None)))), i(1e300, None)],
            many: [("x\"\u{e9}".to_string(), i(0.0, None))].into(),
            maybe: Some("text".into()),
            n: i64::MIN,
            pairs: vec![(7, "seven".into())],
            small: 255,
        }
    }

    /// The same record as serde_json reads, from the text and from a text with white space.
    fn same<T: Debug + PartialEq + Serialize + DeserializeOwned>(t: &T) {
        for text in [serde_json::to_vec(t).unwrap(), serde_json::to_vec_pretty(t).unwrap()] {
            assert_eq!(&read::<T>(&text).unwrap(), t);
        }
    }

    #[test]
    fn a_struct_written_as_a_list_is_refused_at_every_depth() {
        let o = outer();
        same(&o);
        let v = serde_json::to_value(&o).unwrap();
        // The map `many` is no struct: serde_json refuses a list in its place too. It takes the five others.
        let (mut taken_before, forms) = (0, listed(&v));
        for l in &forms {
            let text = serde_json::to_vec(l).unwrap();
            taken_before += usize::from(serde_json::from_slice::<Outer>(&text).is_ok());
            assert!(read::<Outer>(&text).is_err(), "{l}");
        }
        assert_eq!((forms.len(), taken_before), (6, 5), "serde_json itself takes lists");
    }

    /// Everything else is answered as serde_json answers it.
    #[test]
    fn other_texts_get_the_same_answer_as_from_serde_json() {
        let good = serde_json::to_string(&outer()).unwrap();
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        for text in [
            good.as_str(),
            &good.replace("255", "256"),
            &good.replace("255", "1.0"),
            &good.replace("true", "null"),
            &good.replace("-2.5", "3"),
            &good.replace("\"n\"", "\"flag\""),
            &good.replace("\"n\":", "\"m\":1,\"n\":"),
            &format!("{good} "),
            &format!("{good}1"),
            &good[..good.len() - 1],
            &deep,
            "null",
            "",
        ] {
            let (a, b) = (serde_json::from_str::<Outer>(text), read::<Outer>(text.as_bytes()));
            assert_eq!(a.is_ok(), b.is_ok(), "{text}");
            assert_eq!(a.ok(), b.ok(), "{text}");
            let (a, b) = (serde_json::from_str::<Value>(text), read::<Value>(text.as_bytes()));
            assert_eq!(a.ok(), b.ok(), "{text}");
        }
        assert!(read::<Value>(b"[\"\xff\"]").is_err(), "not UTF-8");
    }

    /// The real records: every list form is refused.
    #[test]
    fn network_records_are_refused_as_lists() {
        fn check<T: Debug + PartialEq + Serialize + DeserializeOwned>(v: Value) -> usize {
            let t: T = serde_json::from_value(v).unwrap();
            same(&t);
            let forms = listed(&serde_json::to_value(&t).unwrap());
            assert!(!forms.is_empty());
            for l in &forms {
                assert!(read::<T>(&serde_json::to_vec(l).unwrap()).is_err(), "{l}");
            }
            forms.len()
        }
        let hex = |n: usize| "a".repeat(n);
        let consent = json!({"consent": {"kind": "voice", "voice_id": "v", "speaker": "S", "granted_to": "G",
                                         "uses": ["share"], "expires_ms": 2, "public_key": hex(64)},
                             "signature": hex(128)});
        let program = json!({"name": "hum", "duration_ms": 100, "sample_rate": 16000, "f0_start_hz": 100,
                             "f0_end_hz": 120.5, "am_hz": 0, "noise_mix": 0.1, "gain": 1, "notes": ""});
        let n = [
            check::<crate::body_atlas::PeerSegment>(json!({
                "states": [{"id": hex(32), "app": "x", "source": "tree", "dhash": -1, "nodes": 3, "label": null}],
                "edges": [{"from": hex(32), "action": "click|button:Save", "to": hex(32), "ok": 1, "fail": 0}]})),
            check::<crate::body_pack::RecipesSegment>(json!({"recipes": [
                {"name": "r", "title": "R", "app": "x", "doc_kinds": [], "contributors": 2,
                 "steps": [{"text": "open it", "needs": [], "checkpoint": true}]}]})),
            check::<crate::body_pack::SoundsSegment>(json!({"events": [
                {"label": "door", "masks": [1, 2], "voice_derived": true, "consent": consent}]})),
            check::<crate::body_pack::VocalSegment>(json!({"gestures": [
                {"program": program, "voice_derived": false}]})),
        ];
        assert_eq!(n, [3, 3, 4, 3]);
    }
}

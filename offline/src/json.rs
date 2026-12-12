//! Strict JSON parsing and Alpha 4's sorted, UTF-8 JSON digest convention.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;

struct Strict(Value);
struct Parser;
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Parser).map(Strict)
    }
}
impl<'de> Visitor<'de> for Parser {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value with unique keys")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if v.is_finite() {
            Ok(v.into())
        } else {
            Err(E::custom("nonfinite number"))
        }
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut a = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            a.push(v)
        }
        Ok(Value::Array(a))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            obj.insert(key, map.next_value::<Strict>()?.0);
        }
        Ok(Value::Object(obj))
    }
}
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<Strict>(bytes)
        .map(|v| v.0)
        .map_err(|e| e.to_string())
}

fn encode(v: &Value, hash: &mut Sha256) {
    match v {
        Value::Array(a) => {
            hash.update(b"[");
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    hash.update(b",")
                }
                encode(x, hash);
            }
            hash.update(b"]");
        }
        Value::Object(m) => {
            hash.update(b"{");
            // Sort explicitly, including if a parent crate enables preserve_order.
            let mut pairs: Vec<_> = m.iter().collect();
            pairs.sort_unstable_by_key(|(k, _)| *k);
            for (i, (k, x)) in pairs.into_iter().enumerate() {
                if i > 0 {
                    hash.update(b",")
                }
                hash.update(serde_json::to_string(k).expect("string"));
                hash.update(b":");
                encode(x, hash);
            }
            hash.update(b"}");
        }
        Value::Number(n) if n.is_f64() => {
            let s = n.to_string();
            // The study writer uses scientific notation from 1e-5 down.
            if let Some(digits) = s.trim_start_matches('-').strip_prefix("0.0000") {
                let sign = if s.starts_with('-') { "-" } else { "" };
                let (first, rest) = digits.split_at(1);
                let point = if rest.is_empty() { "" } else { "." };
                hash.update(format!("{sign}{first}{point}{rest}e-05"));
                return;
            }
            if let Some((mantissa, exp)) = s.split_once('e') {
                let e = exp.parse::<i32>().expect("finite exponent");
                hash.update(format!("{mantissa}e{e:+03}"));
            } else {
                hash.update(s)
            }
        }
        _ => hash.update(v.to_string()),
    }
}
pub fn digest(v: &Value) -> String {
    let mut hash = Sha256::new();
    encode(v, &mut hash);
    format!("{:x}", hash.finalize())
}

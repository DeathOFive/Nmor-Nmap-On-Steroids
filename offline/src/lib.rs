//! Native verifier for local PERC statistical study records.
mod json;
use json::{digest, parse};
use serde_json::{Value, json};
use std::{collections::HashSet, fs::File, io::Read, path::Path};
type Check<T> = Result<T, String>;
const FILES: [&str; 6] = [
    "training",
    "validation",
    "test",
    "model",
    "certificate",
    "results",
];
const DEMO: [&[u8]; 6] = [
    include_bytes!("../synthetic/training.json"),
    include_bytes!("../synthetic/validation.json"),
    include_bytes!("../synthetic/test.json"),
    include_bytes!("../synthetic/model.json"),
    include_bytes!("../synthetic/certificate.json"),
    include_bytes!("../synthetic/results.json"),
];
const LIMIT: u64 = 16 * 1024 * 1024;
const MAX: u64 = 100_000;
const ASSUMPTIONS: &str = "Fixed rule selected without validation data; independent identically distributed units; same deployment distribution; one validation use. Unit IDs alone cannot establish independence.";
fn ensure(ok: bool, msg: &str) -> Check<()> {
    if ok { Ok(()) } else { Err(msg.into()) }
}
fn count(m: &Value, key: &str, limit: u64) -> Check<u64> {
    m[key]
        .as_u64()
        .filter(|&n| n <= limit)
        .ok_or_else(|| format!("invalid count: {key}"))
}
fn num(v: &Value, key: &str) -> Check<f64> {
    v[key]
        .as_f64()
        .filter(|x| x.is_finite())
        .ok_or_else(|| format!("invalid number: {key}"))
}
fn ids(value: &Value, rows: bool) -> Check<HashSet<&str>> {
    let a = value.as_array().ok_or("expected array")?;
    ensure(
        !a.is_empty() && a.len() <= MAX as usize,
        "invalid study size",
    )?;
    let mut set = HashSet::with_capacity(a.len());
    for elem in a {
        let s = if rows { &elem["unit_id"] } else { elem };
        let id = s.as_str().ok_or("missing unit ID")?;
        ensure(
            (1..=128).contains(&id.len())
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.:+-".contains(&c)),
            "invalid unit ID",
        )?;
        ensure(set.insert(id), "duplicate unit ID")?;
    }
    Ok(set)
}
fn ratio(m: &Value, key: &str, n: u64, d: u64) -> Check<()> {
    if d == 0 {
        return ensure(
            m.get(key) == Some(&Value::Null),
            "undefined metric must be null",
        );
    }
    ensure(
        num(m, key)? == n as f64 / d as f64,
        &format!("{key} mismatch"),
    )
}
fn summary(m: &Value, n: u64) -> Check<(u64, u64)> {
    let a = count(m, "accepted", n)?;
    let e = count(m, "errors", a)?;
    ratio(m, "coverage", a, n)?;
    ratio(m, "selective_error", e, a)?;
    Ok((a, e))
}
fn metrics(m: &Value, n: u64) -> Check<(u64, u64)> {
    let (a, e) = summary(m, n)?;
    ensure(count(m, "n", MAX)? == n, "row count mismatch")?;
    let scored = count(m, "scored", n)?;
    ensure(
        a <= scored && count(m, "unseen_features", n)? == n - scored,
        "scored count mismatch",
    )?;
    let b = "multiclass_brier_on_scored";
    if scored == 0 {
        ensure(m.get(b) == Some(&Value::Null), "Brier score must be null")?
    } else {
        ensure(
            (0.0..=2.000000000001).contains(&num(m, b)?),
            "invalid Brier score",
        )?
    }
    summary(&m["port_hint_baseline"], n)?;
    Ok((a, e))
}
/// Conditional one-sided bound for a fixed rule on independent accepted units.
pub fn bound(a: u64, e: u64, eps: f64, delta: f64) -> Check<(Option<f64>, bool)> {
    ensure(e <= a && a <= MAX, "require errors <= accepted <= 100000")?;
    ensure(
        eps > 0. && eps < 1. && delta > 0. && delta < 1. && delta.recip().is_finite(),
        "invalid epsilon or delta",
    )?;
    if a == 0 {
        return Ok((None, false));
    }
    let upper = (e as f64 / a as f64 + (delta.recip().ln() / (2. * a as f64)).sqrt()).min(1.);
    Ok((Some(upper), upper <= eps))
}
fn link(parent: &Value, key: &str, v: &Value) -> Check<()> {
    ensure(
        parent[key].as_str() == Some(&digest(v)),
        &format!("{key} mismatch"),
    )
}
fn audit(d: &[Value; 6], pin: Option<&str>) -> Check<Value> {
    let [training, validation, test, model, c, r] = d;
    for v in [model, c, r] {
        ensure(v["schema"] == "perc-0.1", "unsupported schema")?;
    }
    ensure(
        c["assumptions"] == ASSUMPTIONS,
        "unexpected validation assumptions",
    )?;
    let train = ids(training, true)?;
    let val = ids(validation, true)?;
    let held = ids(test, true)?;
    ensure(
        train == ids(&model["train_units"], false)? && val == ids(&c["validation_units"], false)?,
        "unit list mismatch",
    )?;
    ensure(
        train.is_disjoint(&val) && train.is_disjoint(&held) && val.is_disjoint(&held),
        "unit ID reused across splits",
    )?;
    let (va, ve) = metrics(&c["metrics"], val.len() as u64)?;
    let (ta, te) = metrics(&r["metrics"], held.len() as u64)?;
    let eps = num(c, "epsilon")?;
    let delta = num(c, "delta")?;
    let (upper, pass) = bound(va, ve, eps, delta)?;
    let key = "risk_upper_bound";
    if let Some(u) = upper {
        let stored = num(c, key)?;
        ensure(
            stored.to_bits().abs_diff(u.to_bits()) <= 1 && (stored <= eps) == pass,
            "risk bound mismatch",
        )?;
    } else {
        ensure(
            c.get(key) == Some(&Value::Null),
            "bound must be null for zero acceptance",
        )?
    }
    ensure(
        c["certified"].as_bool() == Some(pass),
        "certified flag contradicts validation counts",
    )?;
    ensure(
        r["validation_certified"].as_bool() == Some(pass),
        "result contradicts validation counts",
    )?;
    ensure(
        r.get("synthetic_only").is_none_or(Value::is_boolean),
        "invalid synthetic flag",
    )?;
    link(model, "training_sha256", training)?;
    link(c, "validation_sha256", validation)?;
    link(c, "model_sha256", model)?;
    link(r, "model_sha256", model)?;
    link(r, "certificate_sha256", c)?;
    link(r, "test_sha256", test)?;
    let hash = digest(r);
    if let Some(p) = pin {
        ensure(p == hash, "trusted results digest mismatch")?
    }
    Ok(
        json!({"status":"consistent","synthetic_only":r["synthetic_only"],"pin_checked":pin.is_some(),
        "results_sha256":hash,"training_rows":train.len(),
        "validation":{"rows":val.len(),"accepted":va,"errors":ve,"epsilon":eps,"delta":delta,
            "upper_bound":upper,"bound_met":pass},
        "test":{"rows":held.len(),"accepted":ta,"errors":te,"abstained":held.len() as u64-ta,
            "coverage":r["metrics"]["coverage"]}}),
    )
}
fn bundle(mut load: impl FnMut(usize, &str) -> Check<Value>) -> Check<[Value; 6]> {
    let mut d = [const { Value::Null }; 6];
    for (i, name) in FILES.iter().enumerate() {
        d[i] = load(i, name).map_err(|e| format!("{name}.json: {e}"))?;
    }
    Ok(d)
}
pub fn demo() -> Check<Value> {
    audit(&bundle(|i, _| parse(DEMO[i]))?, None)
}
pub fn verify(dir: &Path, pin: Option<&str>) -> Check<Value> {
    let d = bundle(|_, name| {
        let path = dir.join(format!("{name}.json"));
        let meta = path.symlink_metadata().map_err(|e| e.to_string())?;
        ensure(
            meta.is_file() && meta.len() <= LIMIT,
            "expected regular file up to 16 MiB",
        )?;
        let mut buf = Vec::new();
        File::open(path)
            .and_then(|f| f.take(LIMIT + 1).read_to_end(&mut buf))
            .map_err(|e| e.to_string())?;
        ensure(buf.len() as u64 <= LIMIT, "file exceeds limit")?;
        parse(&buf)
    })?;
    audit(&d, pin)
}

#[cfg(test)]
mod tests;

mod perc_cli;
mod report;

/// Route only explicitly requested offline actions before the normal argument parser.
pub fn dispatch() -> Option<std::process::ExitCode> {
    match std::env::args_os().nth(1)?.to_str()? {
        "--report" => Some(report::cli()),
        "--perc" => Some(perc_cli::cli()),
        _ => None,
    }
}

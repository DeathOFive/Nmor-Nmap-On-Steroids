use crate::{bound, demo, verify};
use serde_json::{Value, json};
use std::{env, path::Path, process::ExitCode};
const HELP: &str = "Nmor PERC | Offline research verification
  nmor --perc demo
  nmor --perc verify DIRECTORY [--pin RESULTS_SHA256]
  nmor --perc bound ACCEPTED ERRORS [EPSILON DELTA]
  Add --json for machine-readable output. Defaults: epsilon = delta = 0.05.
  Exit 0: consistent and bound met. 1: bound unmet or undefined. 2: invalid input.";
fn run(a: &[String]) -> Result<Value, String> {
    match a {
        [cmd] if cmd == "demo" => demo(),
        [cmd, path] if cmd == "verify" => verify(Path::new(path), None),
        [cmd, path, flag, pin] if cmd == "verify" && flag == "--pin" => {
            verify(Path::new(path), Some(pin))
        }
        [cmd, n, k, opts @ ..] if cmd == "bound" && matches!(opts.len(), 0 | 2) => {
            let a = n.parse().map_err(|_| "invalid accepted count")?;
            let e = k.parse().map_err(|_| "invalid error count")?;
            let (eps, delta) = if opts.is_empty() {
                (0.05, 0.05)
            } else {
                (
                    opts[0].parse().map_err(|_| "invalid epsilon")?,
                    opts[1].parse().map_err(|_| "invalid delta")?,
                )
            };
            let (u, pass) = bound(a, e, eps, delta)?;
            Ok(
                json!({"status":"calculated","validation":{"accepted":a,"errors":e,"epsilon":eps,"delta":delta,"upper_bound":u,"bound_met":pass}}),
            )
        }
        _ => Err("invalid arguments. Try --help".into()),
    }
}
pub fn cli() -> ExitCode {
    let Ok(mut a) = env::args_os()
        .skip(2)
        .map(|s| s.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("Expected UTF-8 arguments");
        return ExitCode::from(2);
    };
    let machine = a.iter().any(|s| s == "--json");
    a.retain(|s| s != "--json");
    if a == ["--help"] || a == ["-h"] {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if a == ["--version"] {
        println!("nmor --perc {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let result = match run(&a) {
        Ok(v) => v,
        Err(e) => {
            if machine {
                println!("{}", json!({"status":"invalid","error":e}))
            } else {
                eprintln!("PERC rejected input: {e}")
            }
            return ExitCode::from(2);
        }
    };
    let v = &result["validation"];
    let pass = v["bound_met"] == true;
    if machine {
        println!("{result}");
    } else {
        println!(
            "Nmor PERC   /   {}   /   offline",
            env!("CARGO_PKG_VERSION")
        );
        if let Some(t) = result.get("test") {
            let kind = if result["synthetic_only"] == true {
                "SYNTHETIC"
            } else {
                "USER-SUPPLIED"
            };
            println!("{kind}   Six artifacts consistent");
            println!(
                "Test         {} accepted   {} abstained   {} total",
                t["accepted"], t["abstained"], t["rows"]
            );
            println!(
                "Results      {}",
                result["results_sha256"].as_str().unwrap_or_default()
            );
            if result["pin_checked"] == true {
                println!("Digest       Matches supplied pin")
            }
        }
        let upper = v["upper_bound"]
            .as_f64()
            .map_or_else(|| "undefined".into(), |u| format!("{:.4}%", 100. * u));
        println!(
            "Validation   {} accepted   {} errors",
            v["accepted"], v["errors"]
        );
        println!(
            "Bound        {}   epsilon {}   delta {}   {}",
            upper,
            v["epsilon"],
            v["delta"],
            if pass { "MET" } else { "UNMET" }
        );
        println!("Conditional on a fixed rule and independent, identically distributed units.");
    }
    ExitCode::from(if pass { 0 } else { 1 })
}

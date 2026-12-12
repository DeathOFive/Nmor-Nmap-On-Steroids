use std::process::{Command, Output};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nmor-offline"))
        .arg("--perc")
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn invalid_command() {
    assert_eq!(run(&["other"]).status.code(), Some(2))
}
#[test]
fn missing_study() {
    assert_eq!(run(&["verify", "missing_directory"]).status.code(), Some(2))
}
#[test]
fn unmet_is_distinct_from_invalid() {
    assert_eq!(run(&["bound", "0", "0"]).status.code(), Some(1));
    assert_eq!(run(&["bound", "10", "11"]).status.code(), Some(2));
    assert_eq!(run(&["bound", "600", "0"]).status.code(), Some(0));
}
#[test]
fn json_output() {
    let r = run(&["bound", "599", "0", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["validation"]["bound_met"], false);
    assert_eq!(r.status.code(), Some(1));
}
#[test]
fn embedded_and_external_agree() {
    let a = run(&["demo", "--json"]);
    let b = run(&["verify", "synthetic", "--json"]);
    assert!(a.status.success() && b.status.success());
    assert_eq!(a.stdout, b.stdout);
}
#[test]
fn wrong_pin() {
    assert_eq!(
        run(&["verify", "synthetic", "--pin", "incorrect"])
            .status
            .code(),
        Some(2)
    )
}
fn report(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nmor-offline"))
        .arg("--report")
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn report_help() {
    assert!(report(&["--help"]).status.success())
}
#[test]
fn refuse_overwrite() {
    let file = std::env::temp_dir().join(format!("nmor-test-{}-exists", std::process::id()));
    let f = std::fs::File::create_new(&file).unwrap();
    drop(f);
    let args = ["examples/first.xml", "-o", file.to_str().unwrap()];
    assert_eq!(report(&args).status.code(), Some(2));
    assert!(std::fs::read(&file).unwrap().is_empty());
    std::fs::remove_file(file).unwrap()
}
#[test]
fn compare_formats() {
    for fmt in ["json", "html", "csv", "text"] {
        let v = report(&[
            "examples/first.xml",
            "--compare",
            "examples/second.jsonl",
            "--format",
            fmt,
        ]);
        assert!(v.status.success());
        assert!(!v.stdout.is_empty());
        assert!(v.stderr.is_empty());
    }
}
#[test]
fn no_fallback_on_invalid_options() {
    for bad in ["--format", "--bogus", "--compare"] {
        let r = report(&["examples/second.json", bad]);
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
    }
}
#[test]
fn standalone_has_no_network_mode() {
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_nmor-offline"))
            .arg("invalid")
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

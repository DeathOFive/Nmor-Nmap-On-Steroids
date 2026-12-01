//! Tests exercise real Nmor process output and local loopback sockets.
use serde_json::Value;
use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};

#[test]
fn json_is_one_clean_document() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let result = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .args(["--format", "json", "-sT", "-Pn", "-p", &port, "127.0.0.1"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data: Value =
        serde_json::from_slice(&result.stdout).expect("valid JSON without human headers");
    assert_eq!(data["schema_version"], "1.0");
    assert_eq!(data["summary"]["open"], 1);
    assert_eq!(data["hosts"][0]["ports"][0]["state"], "open");
    let id = &data["hosts"][0]["ports"][0]["service_identity"];
    assert_eq!(id["probe_status"], "not_requested");
    assert!(id["observed_protocol"].is_null());
}

#[test]
fn agent_mode_emits_jsonl_events() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let result = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .args(["--agent-mode", "-Pn", "-p", &port, "127.0.0.1"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let lines: Vec<Value> = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid event"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["event"], "host");
    assert_eq!(lines[1]["result"]["event"], "summary");
}

#[test]
fn mcp_initialize_and_tools_list_are_protocol_only() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{}",serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})).unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
    )
    .unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "nmor");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 2);
}

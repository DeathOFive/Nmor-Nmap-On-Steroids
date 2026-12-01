//! Integration tests exercise Nmor end-to-end on local loopback only.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

#[test]
fn cli_detects_http_title_and_server_on_custom_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        // TCP connect scan, then one service connection (skip discovery with -Pn).
        listener.set_nonblocking(true).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut round = 0;
        while round < 2 && std::time::Instant::now() < until {
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                Err(e) => panic!("mock accept failed: {e}"),
            };
            if round == 1 {
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).unwrap();
                stream.write_all(b"HTTP/1.1 200 OK\r\nServer: NmorFixture/1.0\r\nContent-Type: text/html\r\nContent-Length: 34\r\nConnection: close\r\n\r\n<html><title>Demo Page</title></html>").unwrap();
            }
            round += 1;
        }
        assert_eq!(round, 2, "Nmor did not connect for the service probe");
    });
    let result = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .args([
            "--format",
            "json",
            "-Pn",
            "-sV",
            "--service-timeout",
            "2000",
            "--http-ports",
            &port.to_string(),
            "--tls-ports",
            "443",
            "-p",
            &port.to_string(),
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        json["hosts"][0]["ports"][0]["service"]["http"]["status"],
        200
    );
    assert_eq!(
        json["hosts"][0]["ports"][0]["service"]["http"]["title"],
        "Demo Page"
    );
    assert_eq!(
        json["hosts"][0]["ports"][0]["service"]["product"],
        "NmorFixture/1.0"
    );
    assert!(json["hosts"][0]["ports"][0]["latency_ms"].is_number());
    let id = &json["hosts"][0]["ports"][0]["service_identity"];
    assert_eq!(id["observed_protocol"], "http");
    assert_eq!(id["evidence"], "protocol_observed");
}

#[test]
fn rejects_invalid_service_concurrency() {
    let result = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .args([
            "--format",
            "json",
            "-Pn",
            "-p",
            "80",
            "--service-concurrency",
            "0",
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--service-concurrency"));
}

#[test]
fn mcp_rejects_unrecognized_arguments() {
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_nmor"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(
        input,
        "{}",
        serde_json::json!({
            "jsonrpc":"2.0", "id":7, "method":"tools/call",
            "params": {"name":"scan_tcp", "arguments": {
                "targets":["127.0.0.1"], "unknown_switch": true
            }}
        })
    )
    .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value =
        serde_json::from_slice(output.stdout.split(|c| *c == b'\n').next().unwrap()).unwrap();
    assert_eq!(response["result"]["isError"], true);
}

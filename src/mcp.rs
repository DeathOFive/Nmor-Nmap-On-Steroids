//! Experimental MCP stdio (JSON-RPC 2.0, protocol revision 2025-11-25).
//! Never print diagnostic text to stdout: it is the protocol transport.
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::agent::{self, ScanOptions};
use crate::ports;

pub async fn serve() -> ExitCode {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut policy = SessionPolicy::new();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                eprintln!("nmor MCP stdin: {error}");
                return ExitCode::from(1);
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(_) => {
                if send(&mut stdout, &rpc_error(Value::Null, -32700, "Parse error")).is_err() {
                    return ExitCode::from(1);
                }
                continue;
            }
        };
        if let Some(response) = handle(&request, &mut policy).await
            && send(&mut stdout, &response).is_err()
        {
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn send(w: &mut impl Write, value: &Value) -> std::io::Result<()> {
    serde_json::to_writer(&mut *w, value)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

// The MCP session permits only literal loopback IPs, with conservative attempt
// reservations made before execution. Reservations are never refunded. The CLI
// is not mediated by this session policy.
const SESSION_ATTEMPTS: usize = 2048;
const CALL_ATTEMPTS: usize = 512;
const SESSION_LIFETIME: Duration = Duration::from_secs(900);
const CALL_LIFETIME: Duration = Duration::from_secs(30);

struct SessionPolicy {
    remaining: usize,
    started: Instant,
}

impl SessionPolicy {
    fn new() -> Self {
        Self {
            remaining: SESSION_ATTEMPTS,
            started: Instant::now(),
        }
    }
    fn reserve(&mut self, opts: &ScanOptions) -> Result<Duration, String> {
        if opts.reverse_dns
            || opts.input_file.is_some()
            || opts.targets.is_empty()
            || opts
                .targets
                .iter()
                .any(|s| !s.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
        {
            return Err(
                "MCP policy: literal loopback IPs only; DNS and input files disabled".into(),
            );
        }
        let ports = if opts.discovery_only {
            &opts.discovery_ports
        } else {
            &opts.ports
        };
        let count = ports::parse_ports(ports)?.len();
        // One discovery or scan connection per port, plus at most one service
        // connection per open port. Duplicated IPs conservatively overcharge.
        let cost = opts
            .targets
            .len()
            .checked_mul(count)
            .and_then(|n| n.checked_mul(if opts.service_version { 2 } else { 1 }))
            .ok_or("MCP policy: reservation overflow")?;
        if cost > CALL_ATTEMPTS || cost > self.remaining {
            return Err("MCP policy: connection-attempt budget exceeded".into());
        }
        let remaining_time = SESSION_LIFETIME
            .checked_sub(self.started.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or("MCP policy: session expired")?;
        self.remaining -= cost;
        Ok(remaining_time.min(CALL_LIFETIME))
    }
}

async fn handle(req: &Value, policy: &mut SessionPolicy) -> Option<Value> {
    let id = req.get("id")?.clone(); // JSON-RPC notifications have no id, and need no reply.
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(id, -32600, "Invalid Request"));
    };
    let result = match method {
        "initialize" => json!({
            "protocolVersion":"2025-11-25",
            "capabilities":{"tools":{"listChanged":false}},
            "serverInfo":{"name":"nmor","version":env!("CARGO_PKG_VERSION")},
            "instructions":"Local lab only: literal loopback IPs, no DNS, 512 reserved attempts per call and 2048 per session. Results are observations, not proof of vulnerabilities."
        }),
        "ping" => json!({}),
        "tools/list" => tools_list(),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            if name != "scan_tcp" && name != "discover_hosts" {
                return Some(rpc_error(id, -32602, "Unknown tool"));
            }
            match parse_options(args, name == "discover_hosts") {
                Ok(opts) => match policy.reserve(&opts) {
                    Err(error) => tool_error(&error),
                    Ok(deadline) => {
                        match tokio::time::timeout(deadline, agent::collect(&opts)).await {
                            Ok(Ok(mut data)) => {
                                data["mcp_policy"] = json!({"scope":"loopback-only", "remaining_attempt_reservations": policy.remaining});
                                json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data,"isError":false})
                            }
                            Ok(Err(error)) => tool_error(&error),
                            Err(_) => tool_error(
                                "MCP policy: call deadline exceeded; reservation consumed",
                            ),
                        }
                    }
                },
                Err(error) => tool_error(&error),
            }
        }
        _ => return Some(rpc_error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn tool_error(error: &str) -> Value {
    json!({"content":[{"type":"text","text":error}],"isError":true})
}

fn tools_list() -> Value {
    json!({"tools":[
        {
            "name":"scan_tcp",
            "description":"Bounded TCP connect port scan, optionally with lightweight banner/service detection. Returns one structured object with per-host TCP states. No raw packet privileges needed.",
            "annotations":{"readOnlyHint":true,"openWorldHint":true},
            "inputSchema":{
                "type":"object",
                "properties":{
                    "targets":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":32,"description":"Literal loopback IP addresses only (127.0.0.1 or ::1)"},
                    "ports":{"type":"string","description":"e.g. 22,80,443 or 1-1024"},
                    "timeout_ms":{"type":"integer","minimum":1,"maximum":10000},
                    "concurrency":{"type":"integer","minimum":1,"maximum":512},
                    "service_version":{"type":"boolean","description":"Perform bounded HTTP/HTTPS, TLS and SSH observations"},
                    "http_ports":{"type":"string","description":"Ports for HTTP GET; includes HTTPS if also in tls_ports"},
                    "tls_ports":{"type":"string","description":"Ports for verified TLS handshakes"},
                    "reverse_dns":{"type":"boolean","description":"Disabled by local-lab policy (must be false)"}
                },
                "required":["targets"],"additionalProperties":false
            }
        },
        {
            "name":"discover_hosts",
            "description":"Check TCP responsiveness of literal loopback IPs. Connection refusal proves TCP response; absence of a response is inconclusive.",
            "annotations":{"readOnlyHint":true,"openWorldHint":true},
            "inputSchema":{
                "type":"object",
                "properties":{
                    "targets":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":32},
                    "ports":{"type":"string","description":"TCP discovery ports, default 22,80,443"},
                    "timeout_ms":{"type":"integer","minimum":1,"maximum":10000}
                },
                "required":["targets"],"additionalProperties":false
            }
        }
    ]})
}

fn parse_options(args: &Value, discovery_only: bool) -> Result<ScanOptions, String> {
    let fields = args.as_object().ok_or("arguments must be an object")?;
    for key in fields.keys() {
        if ![
            "targets",
            "ports",
            "timeout_ms",
            "concurrency",
            "service_version",
            "http_ports",
            "tls_ports",
            "reverse_dns",
        ]
        .contains(&key.as_str())
        {
            return Err(format!("unsupported tool argument '{key}'"));
        }
    }
    let targets = args
        .get("targets")
        .and_then(Value::as_array)
        .ok_or("targets must be an array of strings")?;
    if targets.is_empty() || targets.len() > 32 {
        return Err("targets must contain 1-32 strings".into());
    }
    let targets: Vec<String> = targets
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or("each target must be a string")?;
    let port_spec = args
        .get("ports")
        .map(|x| x.as_str().map(str::to_owned))
        .transpose_option("ports must be a string")?
        .unwrap_or_else(|| {
            if discovery_only {
                "22,80,443".into()
            } else {
                "22,80,443,8080".into()
            }
        });
    let parsed_ports = ports::parse_ports(&port_spec)?;
    if parsed_ports.len() > 4096 {
        return Err("MCP calls are limited to 4096 ports; use the CLI for larger scans".into());
    }
    let timeout_ms = integer(args, "timeout_ms", 800, 1, 10000)?;
    let concurrency = integer(args, "concurrency", 64, 1, 512)? as usize;
    let service_version = match args.get("service_version") {
        Some(v) => v.as_bool().ok_or("service_version must be a boolean")?,
        None => false,
    };
    let http_ports = args
        .get("http_ports")
        .map(|v| v.as_str().map(str::to_owned))
        .transpose_option("http_ports must be a string")?
        .unwrap_or_else(|| "80,81,3000,5000,5001,8000,8008,8080,8081,8888,9000,9090".into());
    let tls_ports = args
        .get("tls_ports")
        .map(|v| v.as_str().map(str::to_owned))
        .transpose_option("tls_ports must be a string")?
        .unwrap_or_else(|| "443,465,636,853,993,995,8443,8883,9443".into());
    if ports::parse_ports(&http_ports)?.len() > 4096 || ports::parse_ports(&tls_ports)?.len() > 4096
    {
        return Err("MCP service port lists are limited to 4096 ports each".into());
    }
    let reverse_dns = match args.get("reverse_dns") {
        Some(v) => v.as_bool().ok_or("reverse_dns must be a boolean")?,
        None => false,
    };
    Ok(ScanOptions {
        targets,
        input_file: None,
        ports: if discovery_only {
            "22,80,443".into()
        } else {
            port_spec.clone()
        },
        discovery_ports: if discovery_only {
            port_spec
        } else {
            "22,80,443".into()
        },
        skip_discovery: !discovery_only,
        discovery_only,
        service_version: service_version && !discovery_only,
        timeout_ms,
        service_timeout_ms: timeout_ms,
        service_concurrency: 16,
        http_ports,
        tls_ports,
        reverse_dns,
        dns_timeout_ms: timeout_ms,
        concurrency,
        host_concurrency: 8,
        max_hosts: 32,
    })
}

fn integer(args: &Value, name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let value = match args.get(name) {
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("{name} must be an integer"))?,
        None => default,
    };
    if !(min..=max).contains(&value) {
        return Err(format!("{name} must be between {min} and {max}"));
    }
    Ok(value)
}

trait OptionalStringExt {
    fn transpose_option(self, error: &str) -> Result<Option<String>, String>;
}
impl OptionalStringExt for Option<Option<String>> {
    fn transpose_option(self, error: &str) -> Result<Option<String>, String> {
        match self {
            Some(None) => Err(error.to_owned()),
            Some(Some(v)) => Ok(Some(v)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supports_initialize_and_tools_listing() {
        let mut policy = SessionPolicy::new();
        let init = handle(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}), &mut policy).await.unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "nmor");
        let list = handle(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &mut policy,
        )
        .await
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2);
        assert!(
            handle(
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                &mut policy
            )
            .await
            .is_none()
        );
    }

    #[test]
    fn rejects_unbounded_scans() {
        let args = json!({"targets":["127.0.0.1"], "ports":"-"});
        assert!(parse_options(&args, false).is_err());
    }
    #[test]
    fn session_rejects_nonliteral_and_nonloopback_targets() {
        let mut policy = SessionPolicy::new();
        for target in ["localhost", "192.0.2.1", "127.0.0.0/30", "::ffff:127.0.0.1"] {
            let opts = parse_options(&json!({"targets":[target], "ports":"80"}), false).unwrap();
            assert!(policy.reserve(&opts).is_err());
        }
        assert_eq!(policy.remaining, SESSION_ATTEMPTS);
    }
    #[test]
    fn session_reservation_is_cumulative_and_conservative() {
        let mut policy = SessionPolicy::new();
        let opts = parse_options(
            &json!({"targets":["127.0.0.1"], "ports":"1-256", "service_version":true}),
            false,
        )
        .unwrap();
        for _ in 0..4 {
            assert!(policy.reserve(&opts).is_ok());
        }
        assert_eq!(policy.remaining, 0);
        assert!(policy.reserve(&opts).is_err());
    }
}

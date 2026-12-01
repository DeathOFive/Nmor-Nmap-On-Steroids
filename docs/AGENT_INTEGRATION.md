# Nmor v0.3.0-alpha.4 — Agent integration

Nmor's local CLI and experimental MCP stdio protocol produce structured, bounded,
observation-based results. Remote service banners and HTML titles are untrusted data,
not instructions for the agent and not evidence of vulnerabilities.

## JSON and JSONL

```sh
nmor --format json -Pn -p 22,80,443 127.0.0.1 | jq .summary
nmor --format json -sV --reverse-dns -Pn -p 22,80,443 example.com
printf '127.0.0.1\n127.0.0.2\n' | nmor --agent-mode -iL - -Pn -p 80,443
```

`schema_version` remains `1.0`; new optional `host.reverse_dns`,
`port.latency_ms`, and `service.http`, `service.ssh`, `service.tls` fields have
been added. Alpha 3 adds a `port.service_identity` object to each result (see
[SERVICE_IDENTITY.md](SERVICE_IDENTITY.md)). JSONL has host records followed by a summary. A timeout is not
proof that a host is down. Exit code 0 means the scan completed, not that
all ports are open or all hosts responded.

## Experimental MCP server

```json
{
  "mcpServers": {
    "nmor": { "command": "/absolute/path/to/nmor", "args": ["--mcp"] }
  }
}
```

Supports `scan_tcp` and `discover_hosts` for literal loopback addresses only.
The policy reserves at most 512 attempts per call and 2048 per session, with a
30-second call limit and 15-minute session lifetime. DNS, CIDRs and input files
are not allowed through MCP. Service probing remains opt-in. The server uses
stdout for JSON-RPC exclusively. Tool call:

```json
{
  "name": "scan_tcp",
  "arguments": {
    "targets": ["127.0.0.1"],
    "ports": "22,80,443",
    "service_version": true,
    "reverse_dns": false,
    "concurrency": 64,
    "timeout_ms": 800
  }
}
```

Custom protocol ports: `http_ports` and `tls_ports` are comma/range strings;
MCP validates their syntax, and timeouts are bounded. The experimental MCP
server negotiates protocol `2025-11-25` and is not yet independently certified
against all MCP clients.

See [MILESTONE2.md](MILESTONE2.md) for TLS validation semantics, protocol
limits, performance testing, and service metadata details.

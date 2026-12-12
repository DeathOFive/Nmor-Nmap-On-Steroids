## Offline reports

See [strict report validation](offline/README.md) for the standalone Python and Rust tools in this preview.

# Nmor — Nmap On Roids

**v0.3.0-alpha.4 · Linux-first experimental prerelease · GNU GPL-3.0-only**

Nmor is a concurrent TCP-connect port scanner built in Rust. It offers
Nmap-inspired command-line options, machine-readable output for AI agents,
an experimental MCP stdio interface, and service observations from HTTP,
HTTPS/TLS, SSH and other limited plaintext banners.

**Status: experimental alpha prerelease.** Linux release checks cover formatting,
Clippy, unit/integration tests and an optimized build. Publication additionally
requires the GitHub release workflow to pass. Windows is not verified. The previous
[Nmor v0.2.0 Linux Beta](https://github.com/DeathOFive/Nmor-Nmap-On-Steroids/releases/tag/v0.2.0)
remains available. The MIT-licensed Windows prototype is not part of this GPLv3
Linux source; its cross-platform merge remains planned.

## Alpha 4: research preview

- Offline PERC model, selective error bound, evidence hashes, and inventory-only CVE candidate matching (Python 3; no network access).
- MCP restricted to literal loopback IPs, with cumulative session reservations and deadlines; normal CLI unchanged.
- Windows CI candidate and research unit tests; Windows merge and native builds not yet verified.
- See [PERC research specification](docs/PERC_RESEARCH.md) for the mathematical assumptions and test plan. No journal-level novelty or accuracy claims yet.

## Alpha 3: service identity and complete port reporting

- Every requested port is printed in text mode, including closed and timed-out ports.
- A small built-in catalog supplies common TCP service hints without network I/O.
- `-sV` adds protocol observations; hints remain separate from observed protocols.
- JSON, JSONL and MCP include `service_identity` with a catalog version, hint,
  observed protocol, evidence category, and probe outcome.
- A successful TLS handshake alone is not HTTPS evidence. An HTTP response over TLS is required.
- `filtered?` in text mode means timeout/no response, not a verified firewall rule.

See [service identity](docs/SERVICE_IDENTITY.md) for limitations and test cases.

## What's new in the agent-first v0.3 development line

- Concurrent TCP connect (`-sT`), multiple targets, IPv4/IPv6 CIDR,
  target files (`-iL`) and stdin (`-iL -`), TCP host discovery (`-sn`, `-PS`)
- Structured JSON (`--format json`) and streaming JSONL (`--format jsonl` /
  `--agent-mode`), optional `--output path`
- MCP stdio `scan_tcp` and `discover_hosts` tools, local lab session policy
- `-sV` observations: SSH banner, HTTP GET status/Server/Content-Type/HTML title,
  TLS version, cipher, ALPN and verified X.509 certificate metadata
- Explicit service timeout, global service semaphore and per-port connect latency
- Opt-in reverse PTR lookups with `--reverse-dns` and `--dns-timeout`
- `--http-ports` and `--tls-ports` for customized service protocols

For exact behavior and limitations see [Milestone 2](docs/MILESTONE2.md) and
[agent integration](docs/AGENT_INTEGRATION.md).

## Linux build (including Debian/Ubuntu on WSL2)

Install Rust stable from https://rustup.rs and Linux build essentials, then:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
./target/release/nmor --version
```

Dependencies include `tokio-rustls` (ring backend), Mozilla webpki roots,
`x509-parser`, `sha2` and `dns-lookup`. `Cargo.lock` is included; the release workflow uses `--locked` to retain the
resolved dependency versions.

## Try it

```sh
# Terminal A, local-only HTTP listener
python3 -m http.server 8080 --bind 127.0.0.1

# Terminal B: scan and fingerprint local HTTP
cargo run -- -sT -Pn -sV --format json -p 8080 127.0.0.1

# HTTPS/TLS observations: use hostname for SNI and certificate verification
cargo run -- -sT -Pn -sV --reverse-dns --format json -p 443 example.com

# Per-host JSONL for an agent
cargo run -- --agent-mode -Pn -sV -p 22,80,443 127.0.0.1

# Start MCP stdio server (for local MCP clients)
cargo run -- --mcp
```

Supported release packaging on glibc Linux x86_64:

```sh
bash scripts/package-linux.sh
cd dist && sha256sum -c SHA256SUMS.txt
```

## Known limitations

- TCP connect only; no raw SYN, UDP, OS fingerprinting, probe databases,
  automatic CVE/CPE matching, authenticated protocol checks, or TLS cipher enumeration.
- HTTPS probing requires a valid trusted certificate for the requested name.
  Invalid or self-signed certificates are returned as TLS handshake errors,
  never silently accepted.
- Banner and HTTP header versions are **untrusted claims**; no vulnerability
  is asserted from their presence.
- No faster-than-Nmap benchmark claim has been established.
- HTML titles are extracted from a small, static response sample.
- Experimental MCP implementation; test with your chosen agent platform.

**License:** [GNU GPL v3.0 only](LICENSE). The previous public v0.2.0 release
and `main` history are preserved.

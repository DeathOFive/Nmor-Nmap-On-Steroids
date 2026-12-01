# Nmor v0.3.0-alpha.2 — Milestone 2 (Linux development)

This build extends the Alpha 1 agent interface with conservative service observations.
No benchmark establishes that Nmor is faster than Nmap. This is not yet a public release.

## Probes

- `-sV` on **open** TCP ports only.
- HTTP (selected plaintext ports): one bounded `GET /`, HTTP status, Server header,
  Content-Type and HTML title (when present within the first 16 KiB).
- HTTPS (443, 8443, 9443): verified TLS handshake with webpki roots, TLS protocol,
  cipher, ALPN, leaf certificate SHA-256 fingerprint, subject, issuer, expiration,
  and up to 20 DNS SANs, followed by the same bounded HTTP GET where possible.
- Other TLS-hinted ports (465, 636, 853, 993, 995, 8883): verified handshake;
  no application payload is sent.
- SSH: passive banner detection on open ports without sending SSH authentication.
- `--http-ports`/`--tls-ports` override the default probe maps for nonstandard services.
- Reverse DNS is **off by default**; enable `--reverse-dns` (with `--dns-timeout`).
- Per-port `latency_ms` describes the TCP connect attempt, **not** full service fingerprint time.

**Certificate handling:** A certificate trust/name validation failure is returned as
`service.tls.verified=false` with an error message; Nmor never disables verification
or labels those certificate details trusted. Supply the DNS hostname rather than an
IP address for HTTPS virtual hosts. TLS metadata is produced only for successful verified
handshakes. TLS probes do not enumerate every protocol/cipher a server supports.

## CLI examples

```sh
# JSON document, DNS PTR, HTTP & TLS service identification
nmor -sT -Pn -sV --reverse-dns --format json -p 22,80,443 example.com

# Custom HTTP port (replace default list):
nmor --format json -sV -Pn -p 18080 --http-ports 18080 --tls-ports 443 127.0.0.1

# Custom HTTPS port:
nmor --format json -sV -Pn -p 10443 --tls-ports 10443 --http-ports 10443 example.com

# Bound heavy scanning + individual service probe concurrency:
nmor -Pn -sV --format jsonl -p 1-1024 --concurrency 256 --service-concurrency 24 --service-timeout 1500 127.0.0.1

# Agent-friendly output:
nmor --agent-mode -Pn -sV -p 80,443 example.com
```

## Machine output

`hosts[].reverse_dns` is optional; `ports[].latency_ms` is the observed connect
latency. `ports[].service.http`, `.ssh`, and `.tls` appear only when relevant.
`service.product` is an **observed Server header or SSH software string**, not a
verified CPE or CVE claim. The schema remains 1.0 (new optional fields only).
MCP `scan_tcp` accepts optional `service_version`, `http_ports`, `tls_ports`, and
`reverse_dns`. Tool calls remain capped at 32 hosts / 4,096 ports.

## Verification

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
bash scripts/benchmark-local.sh 1-1024
```

`benchmark-local.sh` is a localhost sanity check; it neither tests remote
throughput nor supports superiority claims. For repeatable comparisons,
match scan port sets, timeout values, target count, route and host conditions.

## Limitations and future work

- TCP connect only; no SYN/ACK/UDP/raw probes.
- No ALPN HTTP/2 application requests; HTTPS GET uses HTTP/1.1 ALPN.
- No redirects or JS execution; HTML title is a bounded static-body observation.
- No SMTP STARTTLS, IMAP STARTTLS, proxy or multi-stage protocol authentication.
- No full version probe database, TLS cipher enumeration, CPE mapping or CVE matching.
- Reverse DNS lookups are bounded *in awaited time*; blocking libc lookups may outlive
  a timeout within background worker threads. Host concurrency limits the number
  of simultaneous lookups started by Nmor.
- Current release archives target glibc Linux x86_64; Windows merge planned for v0.3.

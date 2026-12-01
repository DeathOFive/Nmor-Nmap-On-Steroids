# Nmor v0.3.0-alpha.4

Linux x86_64 prerelease of the Rust TCP-connect scanner, with machine-readable agent interfaces and an offline Python research companion.

## Changes since v0.2.0

- JSON and streaming JSONL output for agent integrations.
- Experimental MCP stdio tools for loopback scanning and discovery, with per-call and session connection budgets and deadlines.
- Service observations for HTTP, HTTPS/TLS, SSH and selected plaintext banners; explicit separation of port hints and observed evidence.
- Complete requested-port reporting and optional reverse DNS.
- Offline PERC research prototype with abstention, evidence hashes, conditional selective-risk bounds and operator-inventory CVE candidate matching.
- Dependency lockfile and Rust lint fixes for the release build.

## Validation

The publishing workflow requires Rust formatting, Clippy with warnings denied, all Rust unit/integration tests, 12 Python research tests, an optimized Linux build, version validation and archive checksum verification.

## Downloads

- `nmor-v0.3.0-alpha.4-linux-x86_64.tar.gz`: executable, installers, documentation and research companion. Built on Ubuntu 24.04; requires compatible x86_64 glibc Linux.
- `nmor-v0.3.0-alpha.4-source.zip`: tagged source including Cargo.lock.
- `SHA256SUMS.txt`: SHA-256 checksums for both archives.

Extract the Linux archive, enter `nmor_release`, then run `bash install-linux.sh`. The Python companion requires Python 3 and uses the standard library.

## Experimental scope

This is an alpha, not a stable v0.3.0 release. Windows builds and the Windows merge are unverified. TCP connect only; no raw SYN, UDP or OS fingerprinting. MCP is a restricted experimental interface, not an OS sandbox. PERC is offline research, not a live AI agent or proven accuracy/novelty result. Its statistical bound depends on independent data and a fixed rule. CVE matches are review candidates from operator-supplied verified inventory, not vulnerability findings. SHA-256 hashes are not signatures.

GNU GPL-3.0-only. The previous v0.2.0 Linux Beta remains available.

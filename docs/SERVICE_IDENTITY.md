# Alpha 3 — service identity and evidence provenance

Normal TCP scans label every requested port using Nmor's small built-in common-port
catalog (`nmor-common-tcp-1`). This costs no extra connections. A port hint is a
convention, not a finding about a listening service. The catalog is not a complete
IANA registry and does not reuse Nmap's service database.

With `-sV`, only open ports receive the existing bounded service probes. Protocol
observations supersede hints in the displayed label; the original hint remains
available for comparison. An unsuccessful or ambiguous probe does not promote a
hint to an observation. TLS negotiation alone is classified as TLS, not HTTPS.
The remote banner/product is still an untrusted claim, not an authenticated version.

## Additive JSON schema fields (schema 1.0)

Example for a timeout on TCP 22; this is illustrative, not a measured result:

```json
{
  "port": 22,
  "protocol": "tcp",
  "state": "filtered",
  "latency_ms": 1000,
  "service_identity": {
    "catalog_version": "nmor-common-tcp-1",
    "port_hint": "ssh",
    "observed_protocol": null,
    "evidence": "port_hint",
    "probe_status": "not_open",
    "display_name": "ssh"
  }
}
```

`evidence`: `port_hint`, `protocol_observed`, or `unknown`.
`probe_status`: `not_open`, `not_requested`, `protocol_observed`,
`inconclusive` (partial/ambiguous observation), or `no_observation` (no result).
`no_observation` is not proof that a protocol is absent; it includes timeouts.
The legacy `service` object remains present only when a probe returns evidence.
The `filtered` JSON state remains for compatibility and denotes timeout, not proof
of a filtering device. The text renderer displays `filtered?`.

## Local validation

```sh
cargo fmt --all
cargo test --all-targets
cargo build --release
# In another terminal: python3 -m http.server 8080 --bind 127.0.0.1
./target/release/nmor -sT -Pn -p 22,80,443,8080 127.0.0.1
./target/release/nmor -sT -Pn -sV -p 8080 127.0.0.1
./target/release/nmor -sT -Pn -sV --format json -p 8080 127.0.0.1
```

## Research limits

The provenance model is categorical, not a calibrated probability estimator.
Nmap already distinguishes database-derived and probed service names; these
changes are practical improvements, not a claim of research novelty. A future
research evaluation should use independently labeled fixtures with nonstandard
ports, misleading banners, unknown protocols and unavailable endpoints. Compare
error rate and coverage with port-only hints and active probing, using separate
calibration and test sets before making any statistical guarantees.

References:
- https://www.iana.org/assignments/service-names-port-numbers/
- https://nmap.org/book/output-formats-xml-output.html
- https://nmap.org/book/man-version-detection.html

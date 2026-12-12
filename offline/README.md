# Nmor Alpha 4 | Strict offline reports

For a source checkout, run these commands from the offline directory before using the examples. The release ZIP includes the executable and SHA256SUMS.

```sh
cargo build --release --locked --target-dir target
cp target/release/nmor-offline .
```

Run from this folder on x86-64 Linux with Python 3.10+ and the bundled Linux executable. WSL2 has not been tested for this update.

```sh
chmod +x nmor-offline
sha256sum -c SHA256SUMS
python3 test_reports.py
python3 nmor.py --report examples/second.jsonl --format json
python3 nmor.py --report examples/first.xml --compare examples/second.json --format html -o review.html
```

Use nmor.py for strict exports. It takes a private temporary copy of each local input and validates the same bytes used for export. The unchanged Rust executable alone bypasses the extra checks. The included original Rust patch documents the engine source and does not install the Python checks.

For Nmor schema 1.0 JSON and JSONL the wrapper recomputes open, closed, filtered, errors, services_observed and tls_errors using the Alpha 4 summary rules. It requires explicit integer counts even for zero. It rejects duplicate keys, mixed JSONL version tags and port entries on unscanned hosts. Partial older reports missing these fields will fail. The Rust engine still checks discovery totals and handles Nmap XML run statistics. Elapsed time is reported as supplied. Consistent totals cannot establish whether the input observations are genuine.

Inputs are regular UTF-8 files up to 16 MiB each. Output formats are text, json, csv and html. Invalid reports return 2. Choose a fresh output path. Aggregates still disclose counts and timings.

## Verification

QA.txt records the Linux test run and the separate synthetic PERC demo. Tests compare three valid fixtures across four output formats byte for byte with the original engine, exercise inconsistent summaries and verify output protection. The original engine accepts the second.json example with open changed from 0 to 999 because its export omits that field. The wrapper rejects it. No network measurements or real-world accuracy evaluation were performed.

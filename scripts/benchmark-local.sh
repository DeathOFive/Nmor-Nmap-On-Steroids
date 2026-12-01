#!/usr/bin/env bash
set -euo pipefail
# A reproducible LOCAL throughput sanity-check, not a speed claim vs Nmap.
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
cargo build --release
ports="${1:-1-1024}"
for c in 32 128 256 512; do
  printf '\nNmor local benchmark: concurrency=%s ports=%s\n' "$c" "$ports"
  /usr/bin/time -f 'wall=%e sec  max_rss=%M KB' \
    target/release/nmor -sT -Pn -p "$ports" --concurrency "$c" --timeout 250 127.0.0.1 >/dev/null
done
printf '\nBenchmark results are local-only; environment and port mix affect comparisons.\n'

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
pkg="${1:?usage: bench/bench.sh <package> [save]}"
command -v benchstat >/dev/null || { echo "benchstat not found: go install golang.org/x/perf/cmd/benchstat@latest" >&2; exit 1; }
out="bench/baseline/$pkg.txt"
mkdir -p "$(dirname "$out")"
new="$(mktemp)"
trap 'rm -f "$new"' EXIT
if [[ "$pkg" == agent || "$pkg" == anchor ]]; then
  GOMAXPROCS=4 go test -run='^$' -bench=. -benchmem -count=6 -short -timeout=280s "./$pkg/..." > "$new"
else
  GOMAXPROCS=4 go test -run='^$' -bench=. -benchmem -count=6 -timeout=280s "./$pkg/" > "$new"
fi
if [[ "${2:-}" == save || ! -f "$out" ]]; then
  cp "$new" "$out"
  benchstat "$out"
else
  benchstat "$out" "$new"
fi

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
pkg="${1:?usage: bench/bench.sh <package> [save]}"
mode="${2:-}"
limit="${WRIT_BENCH_LIMIT:-1200}"
[[ $limit =~ ^[1-9][0-9]*$ ]] || { echo "WRIT_BENCH_LIMIT: whole seconds" >&2; exit 2; }
command -v benchstat >/dev/null || { echo "benchstat not found: go install golang.org/x/perf/cmd/benchstat@latest" >&2; exit 1; }
out="bench/baseline/$pkg.txt"
mkdir -p "$(dirname "$out")"
new="$(mktemp)"
gotmp="$(mktemp -d)"
trap 'rm -f "$new"; rm -rf "$gotmp"' EXIT
killer='import os, signal, subprocess, sys
sigs = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
p = None
asked = []
def stop(code):
    for s in sigs:
        signal.signal(s, signal.SIG_IGN)
    if p is not None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(p.pid, 0)
        except ChildProcessError:
            pass
    os._exit(code)
def on(sig, _):
    if p is None:
        asked.append(128 + sig)
    else:
        stop(128 + sig)
for s in sigs:
    signal.signal(s, on)
p = subprocess.Popen(sys.argv[2:], start_new_session=True)
if asked:
    stop(asked[0])
try:
    code = p.wait(timeout=int(sys.argv[1]))
except subprocess.TimeoutExpired:
    code = 124
stop(128 - code if code < 0 else code)'
if [[ "$pkg" == agent || "$pkg" == anchor ]]; then
  args=(-short "./$pkg/...")
else
  args=("./$pkg/")
fi
code=0
GOTMPDIR="$gotmp" GOMAXPROCS=4 python3 -c "$killer" "$limit" go test -run='^$' -bench=. -benchmem -count=6 "${args[@]}" > "$new" || code=$?
if (( code )); then
  (( code == 124 )) && echo "bench: stopped after ${limit}s" >&2
  cat "$new" >&2
  exit "$code"
fi
if [[ "$mode" == save || ! -f "$out" ]]; then
  cp "$new" "$out"
  benchstat "$out"
else
  benchstat "$out" "$new"
fi

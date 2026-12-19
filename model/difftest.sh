#!/bin/bash
# usage: difftest.sh [MAIN]; WRIT_DIFF_RULES=0|1|2: the rules of the generated chains' genesis (default 0, rules 1 and later
# with every anchor's endpoint); WRIT_DIFF_GEN=0: keep diff_gen.qnt instead of generating it again.
set -euo pipefail
cd "$(dirname "$0")"
out="$(pwd)/diff_gen.qnt"
main="${1:-diff}"
quint="$(pwd)/node_modules/.bin/quint"
killer='import os, signal, subprocess, sys, threading, time
parent = os.getppid()
sigs = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM)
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
def watch():
    while os.getppid() == parent:
        time.sleep(1)
    os.kill(os.getpid(), signal.SIGHUP)
if parent > 1:
    threading.Thread(target=watch, daemon=True).start()
try:
    code = p.wait(timeout=int(sys.argv[1]))
except subprocess.TimeoutExpired:
    code = 124
stop(128 - code if code < 0 else code)'
[ "${WRIT_DIFF_GEN:-1}" = 0 ] || WRIT_DIFF_OUT="$out" GOMAXPROCS=4 go test -count=1 -timeout 120s -run TestWriteDifferential ../fold/ >/dev/null
echo "accepted steps by kind (main runs):"
awk '/run d[0-9]+Test = /{m=1} /run d[0-9]+Reject/{m=0} m && /^    \.then\(/{sub(/^    \.then\(/,""); sub(/[()].*/,""); c[$0]++} END{for(k in c) printf "  %s %d\n", k, c[k]}' "$out" | sort
logs=()
status=0
pids=()
stop() {
  for p in ${pids[@]+"${pids[@]}"}; do kill -TERM "$p" 2>/dev/null || true; done
  wait || true
  exit "$1"
}
trap 'stop 130' INT
trap 'stop 143' TERM
trap 'stop 129' HUP
trap 'stop 142' ALRM
for digits in 01 89 2 3 4 5 6 7; do
  if ! grep -qE "^  run d[0-9]*[$digits](Test|Reject)" "$out"; then
    echo "shard: skipped (no tests)"
    continue
  fi
  log="$(mktemp "${TMPDIR:-/tmp}/writ-diff.XXXXXX")"
  logs+=("$log")
  python3 -c "$killer" 3600 "$quint" test "$out" --main="$main" --match="^d[0-9]*[$digits](Test|Reject)" >"$log" 2>&1 &
  pids+=($!)
  (( ${#logs[@]} % 4 )) || { wait || true; pids=(); }
done
wait || true
pids=()
for log in ${logs[@]+"${logs[@]}"}; do
  grep -E '^\s+[0-9]+\) .*failed after' "$log" || true
  if grep -qE '^\s+[0-9]+ failed$' "$log"; then
    echo "shard: failed (log $log)"
    status=1
  elif grep -qE '^\s+[0-9]+ passing' "$log"; then
    echo "shard: clean ($(grep -oE '[0-9]+ passing' "$log"))"
    rm -f "$log"
  else
    echo "shard: unfinished (log $log)"
    status=1
  fi
done
exit $status

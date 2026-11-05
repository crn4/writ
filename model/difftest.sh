#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out="$(pwd)/diff_gen.qnt"
main="${1:-diff}"
quint="$(pwd)/node_modules/.bin/quint"
[ "${WRIT_DIFF_GEN:-1}" = 0 ] || WRIT_DIFF_OUT="$out" GOMAXPROCS=4 go test -count=1 -timeout 120s -run TestWriteDifferential ../fold/ >/dev/null
echo "accepted steps by kind (main runs):"
awk '/run d[0-9]+Test = /{m=1} /run d[0-9]+Reject/{m=0} m && /^    \.then\(/{sub(/^    \.then\(/,""); sub(/[()].*/,""); c[$0]++} END{for(k in c) printf "  %s %d\n", k, c[k]}' "$out" | sort
logs=()
status=0
for digits in 01 2 3 4 5 6 7 89; do
  if ! grep -qE "^  run d[0-9]*[$digits](Test|Reject)" "$out"; then
    echo "shard: skipped (no tests)"
    continue
  fi
  log="$(mktemp "${TMPDIR:-/tmp}/writ-diff.XXXXXX")"
  logs+=("$log")
  /usr/bin/perl -e 'alarm 3600; exec @ARGV' "$quint" test "$out" --main="$main" --match="^d[0-9]*[$digits](Test|Reject)" >"$log" 2>&1 &
done
wait || true
pkill -f "quint_evaluator" || true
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

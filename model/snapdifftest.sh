#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
base="$(pwd)/snapdiff_gen"
files=("${base}_0.qnt" "${base}_1.qnt" "${base}_2.qnt" "${base}_3.qnt")
quint="$(pwd)/node_modules/.bin/quint"
limit="${WRIT_SNAPDIFF_LIMIT:-1500}"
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
pids=()
starting=0
asked=0
stop() {
  if [ "$starting" = 1 ]; then
    asked=1
    return
  fi
  kill -TERM ${pids[@]+"${pids[@]}"} 2>/dev/null || true
  wait ${pids[@]+"${pids[@]}"} 2>/dev/null || true
  exit 130
}
started() {
  starting=0
  if [ "$asked" = 1 ]; then
    stop
  fi
}
trap stop INT TERM HUP
gen="$(mktemp "${TMPDIR:-/tmp}/writ-snapdiff-gen.XXXXXX")"
rm -f "${files[@]}"
starting=1
WRIT_SNAPDIFF_OUT="$base" GOMAXPROCS=4 python3 -c "$killer" 660 go test -count=1 -p 4 -timeout 600s -run '^TestSnapshotDifferential$' \
  ../snapshot/ >"$gen" 2>&1 &
pids=($!)
started
if ! wait "${pids[0]}"; then
  cat "$gen"
  rm -f "$gen"
  echo "generator failed"
  exit 1
fi
pids=()
rm -f "$gen"
runs=$(cat "${files[@]}" | grep -cE '^  run s[0-3]n[0-9]+Test = ' || true)
echo "runs: $runs"
grep -E '^  // cases ' "${files[0]}" | sed 's|^  // |generator: |'
awk '
/^  \/\/ ops: / {
  line = $0; sub(/^  \/\/ /, "", line)
  n = split(line, part, " [|] ")
  split("", f)
  for (i = 1; i <= n; i++) { p = index(part[i], ":"); f[substr(part[i], 1, p - 1)] = substr(part[i], p + 2) }
  k = split(f["ops"], a, " ")
  for (i = 1; i <= k; i++) {
    who = (a[i] ~ /~/) ? "seed" : (a[i] ~ /\*/) ? "thief" : "honest"
    fate = (a[i] ~ /!/) ? "refused by the chain" : "applied"
    name = a[i]; gsub(/[*!~]/, "", name)
    op[name " " who ", " fate]++
  }
  m = split(f["forgeries"], b, " ")
  if (m == 0) forg["none"]++
  for (i = 1; i <= m; i++) forg[b[i]]++
  nf[m]++
  quorum[f["q"] == "true" ? "quorum AppHash" : "honest AppHash"]++
  g = f["go"]; verdict[g]++
  if (g == "accepted") acc[m == 0 ? "honest" : "forged"]++
  c = f["case"]
  kind[c (g == "accepted" ? " accepted" : " refused")]++
  if ("class" in f) { mc = split(f["class"], cl, " "); for (i = 1; i <= mc; i++) class[cl[i] " (go " g ")"]++ }
}
END {
  print "operations by kind, signer and chain verdict:"; for (x in op) printf "  %-44s %d\n", x, op[x] | "sort"; close("sort")
  print "forgeries by kind:"; for (x in forg) printf "  %-12s %d\n", x, forg[x] | "sort"; close("sort")
  print "forgeries per run:"; for (x in nf) printf "  %s: %d\n", x, nf[x] | "sort"; close("sort")
  print "trusted header:"; for (x in quorum) printf "  %-16s %d\n", x, quorum[x] | "sort"; close("sort")
  print "Go verdicts (each one the model must match):"; for (x in verdict) printf "  %-28s %d\n", x, verdict[x] | "sort"; close("sort")
  printf "accepted snapshots: honest %d, forged %d\n", acc["honest"], acc["forged"]
  print "runs by case (a template with its single defect, the template history unforged, or random forgeries) and Go verdict:"
  for (x in kind) printf "  %-40s %d\n", x, kind[x] | "sort"; close("sort")
  print "runs that carry a Revoke after a later operation of its key (revoke-reordered) or twice (revoke-twice):"
  for (x in class) printf "  %-48s %d\n", x, class[x] | "sort"; close("sort")
}' "${files[@]}"
logs=()
starting=1
for shard in 0 1 2 3; do
  log="$(mktemp "${TMPDIR:-/tmp}/writ-snapdiff.XXXXXX")"
  logs+=("$log")
  python3 -c "$killer" "$limit" "$quint" test "${files[$shard]}" --main=snapdiff --max-samples=1 >"$log" 2>&1 &
  pids+=($!)
done
started
wait "${pids[@]}" || true
pids=()
status=0
total=0
for shard in 0 1 2 3; do
  log="${logs[$shard]}"
  want=$(grep -cE "^  run s${shard}n[0-9]+Test = " "${files[$shard]}" || true)
  passing=$(grep -oE '^ +[0-9]+ passing' "$log" | grep -oE '[0-9]+' || echo 0)
  failed=$(grep -oE '^ +[0-9]+ failed$' "$log" | grep -oE '[0-9]+' || echo 0)
  total=$((total + passing))
  if [ "$failed" -gt 0 ]; then
    for name in $(grep -oE '^ +[0-9]+\) s[0-3]n[0-9]+Test failed after' "$log" | grep -oE 's[0-3]n[0-9]+Test'); do
      echo "  $name: $(grep -B1 -E "^  run $name = " "${files[$shard]}" | head -1 | sed 's|^  // ||')"
    done
    echo "shard $shard: failed ($passing passing, $failed failed of $want; log $log)"
    status=1
  elif [ "$want" -gt 0 ] && [ "$passing" -eq "$want" ]; then
    echo "shard $shard: clean ($passing passing of $want)"
    rm -f "$log"
  else
    echo "shard $shard: unfinished ($passing passing of $want; log $log)"
    status=1
  fi
done
if [ "$runs" -eq 0 ] || [ "$total" -ne "$runs" ]; then
  echo "passing $total of $runs runs"
  status=1
fi
exit $status

#!/bin/sh
# ./check.sh stands: Linux tests and stands in Docker; parts and settings in README.md.
set -u

image_default=golang:1.27.0-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc
parts_all="unit live stand nat snapstand"
test_tags="live stand nat snapstand macstand scale"
variant_tags="retainshort testrulesnext standunchecked"
limit_unit=1800
limit_live=900
limit_stand=5400
limit_nat=1500
limit_snapstand=1800

notrun='
./agent/resolver TestLiveResolved needs systemd-resolved and D-Bus (not in this image)
./agent/mobile TestLivePhone a manual run against a phone directory (PHONE_LIVE)
./anchor TestSnapshotStand a measurement: block intervals with and without snapshots, about 30 min, 5 % bound
'
notrun_tags='
macstand a Mac at MACSTAND_HOST
scale load measurements with netem
'

host() {
	keep=${WRIT_STANDS_LOGS:-}
	case $keep in '' | /*) ;; *) keep=$PWD/$keep ;; esac
	cd "$(dirname "$0")" || exit 2
	if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
		echo "stands: Docker is not available"
		exit 3
	fi
	image=${WRIT_STANDS_IMAGE:-$image_default}
	cpus=${WRIT_STANDS_CPUS:-4}
	parts=${WRIT_STANDS_PARTS:-$parts_all}
	run=${WRIT_STANDS_RUN:-}
	partial=0
	[ -z "${WRIT_STANDS_PARTS:-}" ] && [ -z "$run" ] || partial=1
	total=900
	for p in $parts; do
		eval "l=\${limit_$p:-}"
		[ -n "$l" ] || { echo "stands: unknown part $p (parts: $parts_all)"; exit 2; }
		total=$((total + l))
	done
	total=${WRIT_STANDS_LIMIT:-$total}
	case $total in
	'' | *[!0-9]* | 0*) echo "stands: WRIT_STANDS_LIMIT must be whole seconds over 0, not $total"; exit 2 ;;
	esac
	clocksync=0
	docker info -f '{{.OperatingSystem}}' 2>/dev/null | grep -q 'Docker Desktop' && clocksync=1
	modcache=$(go env GOMODCACHE) || exit 2
	go mod download || { echo "stands: go mod download failed"; exit 2; }
	if [ -n "$keep" ]; then
		out=$keep
		mkdir -p "$out" || exit 2
		for f in setup tags $parts_all; do rm -f "$out/$f.status" "$out/$f.log"; done
		rm -f "$out/notrun.txt" "$out/problems.txt" "$out/clocksync.log" "$out/unit-skips.txt"
	else
		out=$(mktemp -d "${TMPDIR:-/tmp}/writ-stands.XXXXXX") || exit 2
	fi
	name=writ-stands-$$
	bg=
	trap '[ -z "$bg" ] || kill "$bg" 2>/dev/null; docker rm -fv "$name" >/dev/null 2>&1' EXIT
	trap '[ -z "$bg" ] || kill "$bg" 2>/dev/null; bg=; if docker rm -fv "$name" >/dev/null 2>&1 || ! docker inspect "$name" >/dev/null 2>&1; then echo "== stands: interrupted, container removed; logs in $out"; else echo "== stands: interrupted; removing container $name failed; logs in $out"; fi; exit 130' INT TERM HUP ALRM
	mem=
	[ -z "${WRIT_STANDS_MEMORY:-}" ] || mem="--memory $WRIT_STANDS_MEMORY"
	start=$(date +%s)
	echo "== stands: $image, $cpus CPUs, limit $total s, parts: $parts${run:+, tests matching $run}, clock fix $clocksync, logs $out"
	/usr/bin/perl -e 'alarm shift; exec @ARGV' "$total" \
		docker run --rm --init --name "$name" --privileged --cpus "$cpus" $mem \
		-v "$PWD:/src:ro" -v "$out:/out" -v "$modcache:/gomod:ro" \
		-e TINI_KILL_PROCESS_GROUP=1 -e PARTS="$parts" -e CLOCKSYNC="$clocksync" -e RUN="$run" \
		"$image" timeout -s KILL "$total" sh /src/check-stands.sh inside &
	bg=$!
	wait "$bg"
	code=$?
	bg=
	[ $code -eq 0 ] || echo "== stands: the container ended with code $code$([ $code -eq 142 ] && echo " (killed at the limit of $total s)")"
	summary "$parts" "$out" "$partial" "$code"
	ok=$?
	echo "== stands: wall time $(($(date +%s) - start)) s"
	if [ $ok -eq 0 ] || [ $ok -eq 4 ] && [ -z "$keep" ]; then
		rm -rf "$out"
	else
		echo "== stands: logs in $out"
	fi
	return $ok
}

summary() {
	bad=0
	echo "== stands summary"
	for p in setup tags $parts_all; do
		f=$2/$p.status
		case " setup tags $1 " in
		*" $p "*) ;;
		*)
			printf '%-10s %s\n' "$p" "not selected"
			continue
			;;
		esac
		if [ -s "$f" ]; then
			read -r st exp pass fail skip secs note < "$f"
			printf '%-10s %-6s expected %s, passed %s, failed %s, skipped %s, %s s%s\n' "$p" "$st" "$exp" "$pass" "$fail" "$skip" "$secs" "${note:+; $note}"
			[ "$st" = ok ] || bad=1
		else
			printf '%-10s %s\n' "$p" "did not finish"
			bad=1
		fi
	done
	[ ! -s "$2/notrun.txt" ] || { echo "not run here:"; sed 's/^/  /' "$2/notrun.txt"; }
	[ ! -s "$2/problems.txt" ] || { echo "problems:"; sed 's/^/  /' "$2/problems.txt"; }
	[ "${4:-0}" = 0 ] || bad=1
	if [ $bad -ne 0 ]; then
		echo "== stands: NOT clean"
		return 1
	fi
	if [ "$3" = 1 ]; then
		echo "== stands: partial (the selected tests passed; not a full run)"
		return 4
	fi
	echo "== stands: clean"
	return 0
}

record() {
	echo "$2 $3 $4 $5 $6 $7 $8" > "/out/$1.status"
}

problem() {
	echo "$*" >> /out/problems.txt
}

clocksync_source='package main

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

const (
	adjMaxerror = 0x4
	adjStatus   = 0x10
	staUnsync   = 0x40
	maxerror    = 100000
)

func main() {
	reported := false
	for {
		var t syscall.Timex
		if _, err := syscall.Adjtimex(&t); err != nil {
			fmt.Println("adjtimex:", err)
			os.Exit(1)
		}
		before := t
		if t.Status&staUnsync != 0 || t.Maxerror > maxerror {
			t = syscall.Timex{Modes: adjStatus | adjMaxerror, Status: before.Status &^ staUnsync, Maxerror: maxerror}
			if _, err := syscall.Adjtimex(&t); err != nil {
				fmt.Println("adjtimex:", err)
				os.Exit(1)
			}
		}
		if !reported {
			var after syscall.Timex
			syscall.Adjtimex(&after)
			fmt.Printf("status %#x maxerror %d us -> status %#x maxerror %d us\n", before.Status, before.Maxerror, after.Status, after.Maxerror)
			reported = true
		}
		time.Sleep(100 * time.Millisecond)
	}
}
'

setup() {
	t0=$(date +%s)
	for i in 1 2 3 4 5 6; do
		apk add -q iproute2 nftables iptables conntrack-tools >/dev/null 2>&1 && break
		sleep 10
	done
	ip netns list >/dev/null 2>&1 && command -v nft iptables conntrack >/dev/null || { problem "setup: apk add iproute2 nftables iptables conntrack-tools failed"; return 1; }
	adduser -D writ >/dev/null 2>&1 || { problem "setup: adduser writ failed"; return 1; }
	mkdir -p /w /cache /w/clocksync /w/t && chown writ /cache && chmod 755 /w /w/t
	cd /src || return 1
	go build -o /w/writ ./cmd/writ && go build -o /w/writ-agent ./cmd/writ-agent && go build -o /w/writ-anchor ./cmd/writ-anchor ||
		{ problem "setup: building writ, writ-agent, writ-anchor failed"; return 1; }
	note="writ, writ-agent, writ-anchor built"
	if [ "$CLOCKSYNC" = 1 ]; then
		printf '%s' "$clocksync_source" > /w/clocksync/main.go
		(cd /w/clocksync && go build -o /w/clocksync-bin main.go) || { problem "setup: building clocksync failed"; return 1; }
		/w/clocksync-bin > /out/clocksync.log 2>&1 &
		cs=$!
		echo $cs >> /tmp/keep.pids
		sleep 1
		kill -0 $cs 2>/dev/null || { problem "setup: clocksync stopped: $(cat /out/clocksync.log)"; return 1; }
		note="$note; clock $(head -1 /out/clocksync.log)"
	fi
	ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | sort > /tmp/links.base
	record setup ok - - - - $(($(date +%s) - t0)) "$note"
}

reset() {
	keep=" $$ $PPID $(tr '\n' ' ' < /tmp/keep.pids) "
	for pid in $(ps -o pid= | tr -d ' '); do
		case $keep in *" $pid "*) continue ;; esac
		kill -KILL "$pid" 2>/dev/null
	done
	ip -all netns delete 2>/dev/null
	nft flush ruleset 2>/dev/null
	for t in filter nat mangle raw; do
		iptables -t $t -F 2>/dev/null
		iptables -t $t -X 2>/dev/null
		ip6tables -t $t -F 2>/dev/null
		ip6tables -t $t -X 2>/dev/null
	done
	ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | sort | comm -13 /tmp/links.base - | while read -r l; do
		ip link del "$l" 2>/dev/null
	done
	for f in -4 -6; do
		ip $f rule show | awk -F: '$1 != 0 && $1 != 32766 && $1 != 32767 {print $1}' | while read -r pref; do
			ip $f rule del pref "$pref" 2>/dev/null
		done
	done
}

allfiles() {
	find /src \( -name '.*' -o -name '_*' -o -name testdata \) -prune -o -name '*.go' -type f -print | sort
}

testfiles() {
	go list -e -tags "$1" -f '{{range .TestGoFiles}}{{$.Dir}}/{{.}}
{{end}}{{range .XTestGoFiles}}{{$.Dir}}/{{.}}
{{end}}' ./... | grep -v '^$' | sort -u
}

words() {
	grep '^//go:build' "$1" | sed 's,^//go:build,,' | tr -c 'A-Za-z0-9_.\n' ' ' | tr ' ' '\n' | grep -v '^$'
}

testnames() {
	d=$(dirname "$1")
	d=.${d#/src}
	sed -n 's/^func \(Test[A-Za-z0-9_]*\)([A-Za-z_][A-Za-z0-9_]* \*testing\.T).*/\1/p' "$1" | while read -r n; do echo "$d $n"; done
}

tagcheck() {
	t0=$(date +%s)
	cd /src || return 1
	bad=
	known="$(go tool dist list | tr '/' '\n' | sort -u) unix cgo race gc gccgo"
	allfiles > /tmp/all.files
	used=$(xargs grep -h '^//go:build' < /tmp/all.files | sed 's,^//go:build,,' | tr -c 'A-Za-z0-9_.\n' ' ' | tr ' ' '\n' | grep -v '^$' | sort -u)
	for t in $used; do
		case " $(echo $known) $test_tags $variant_tags " in *" $t "*) continue ;; esac
		case $t in go1.*) continue ;; esac
		bad="$bad tag $t is not known;"
	done
	for p in live stand nat snapstand; do
		testfiles "$p" | while read -r f; do
			words "$f" | grep -qx "$p" && testnames "$f"
		done | sort -u > /tmp/$p.all
	done
	testfiles "$(echo $test_tags | tr ' ' ,)" > /tmp/linux.files
	(export GOOS=darwin; testfiles "$(echo $test_tags | tr ' ' ,)") > /tmp/darwin.files
	: > /out/notrun.txt
	: > /tmp/closure.bad
	echo "$notrun" | while read -r d n why; do
		[ -n "$d" ] || continue
		cat /tmp/live.all /tmp/stand.all /tmp/nat.all /tmp/snapstand.all | grep -qx "$d $n" || echo "stale exclusion: $d $n is in no part" >> /tmp/closure.bad
	done
	grep '_test\.go$' /tmp/all.files | while read -r f; do
		w=$(words "$f" | tr '\n' ' ')
		hit=
		for t in $test_tags; do
			case " $w " in *" $t "*) hit=1 ;; esac
		done
		[ -n "$hit" ] || continue
		testnames "$f" | while read -r d n; do
			if cat /tmp/live.all /tmp/stand.all /tmp/nat.all /tmp/snapstand.all | grep -qx "$d $n"; then
				why=$(echo "$notrun" | awk -v d="$d" -v n="$n" '$1 == d && $2 == n {$1 = ""; $2 = ""; sub(/^ +/, ""); print}')
				[ -z "$why" ] || echo "$d $n: $why" >> /out/notrun.txt
				continue
			fi
			tagwhy=
			for t in macstand scale; do
				case " $w " in *" $t "*) tagwhy="tag $t, $(echo "$notrun_tags" | awk -v t="$t" '$1 == t {$1 = ""; sub(/^ +/, ""); print}')" ;; esac
			done
			if [ -n "$tagwhy" ]; then
				echo "$d $n: $tagwhy" >> /out/notrun.txt
			elif ! grep -qx "$f" /tmp/linux.files && grep -qx "$f" /tmp/darwin.files; then
				echo "$d $n: not built on Linux (a Mac, as root)" >> /out/notrun.txt
			else
				echo "$d $n (${f#/src/}, //go:build $w) is in no part" >> /tmp/closure.bad
			fi
		done
	done
	[ ! -s /tmp/closure.bad ] || bad="$bad $(tr '\n' ';' < /tmp/closure.bad)"
	sort -o /out/notrun.txt /out/notrun.txt
	ran=$(cat /tmp/live.all /tmp/stand.all /tmp/nat.all /tmp/snapstand.all | wc -l | tr -d ' ')
	excl=$(echo "$notrun" | grep -c '[^ ]')
	ran=$((ran - excl))
	if [ -n "$bad" ]; then
		problem "tags:$bad"
		record tags FAIL - - - - $(($(date +%s) - t0)) "every tagged test must be in a part or listed as not run here"
		return 1
	fi
	record tags ok - - - - $(($(date +%s) - t0)) "$(echo $used | wc -w | tr -d ' ') build tags; $ran tagged tests to run, $(wc -l < /out/notrun.txt | tr -d ' ') listed as not run here"
}

unit() {
	t0=$(date +%s)
	log=/out/unit.log
	chown -R writ /cache
	su writ -s /bin/sh -c "cd /src && GOCACHE=/cache timeout -s KILL $((limit_unit + 60)) go test -short -count=1 -p 4 -timeout ${limit_unit}s -v ./..." > "$log" 2>&1
	code=$?
	okp=$(grep -c '^ok  ' "$log")
	failp=$(grep -c '^FAIL	' "$log")
	nop=$(grep -c '^?   ' "$log")
	pass=$(grep -c '^--- PASS: ' "$log")
	fail=$(grep -c '^--- FAIL: ' "$log")
	skip=$(grep -c '^--- SKIP: ' "$log")
	subskip=$(grep -c '^ \+--- SKIP: ' "$log")
	awk '/^ *--- SKIP: / {sub(/^ */, ""); w = prev; sub(/^ */, "", w); print $0 " <- " w} {prev = $0}' "$log" > /out/unit-skips.txt
	st=ok
	if [ $code -ne 0 ] || [ "$failp" -ne 0 ] || [ "$okp" -eq 0 ] || [ "$fail" -ne 0 ]; then
		st=FAIL
		problem "unit: exit $code; failed packages: $(grep '^FAIL	' "$log" | awk '{print $2}' | tr '\n' ' ')"
		problem "unit: failed tests: $(grep '^--- FAIL: ' "$log" | awk '{print $3}' | tr '\n' ' ')"
	fi
	record unit "$st" - "$pass" "$fail" "$skip" $(($(date +%s) - t0)) "packages: $okp ok, $failp failed, $nop without tests; -short, as user writ; skipped subtests $subskip; every skip with its reason in unit-skips.txt"
}

reason() {
	awk -v n="$1" '$1 == "===" && $2 == "RUN" && $3 == n {f = 1; next} f && /\.go:[0-9]+: / {sub(/^ */, ""); print; exit}' "$2"
}

part() {
	p=$1
	t0=$(date +%s)
	eval "limit=\$limit_$p"
	deadline=$((t0 + limit))
	log=/out/$p.log
	: > "$log"
	: > /tmp/$p.want
	while read -r d n; do
		echo "$notrun" | awk -v d="$d" -v n="$n" '$1 == d && $2 == n {f = 1} END {exit !f}' && continue
		[ -z "$RUN" ] || echo "$n" | grep -q -x -E "$RUN" || continue
		echo "$d $n" >> /tmp/$p.want
	done < /tmp/$p.all
	exp=$(wc -l < /tmp/$p.want | tr -d ' ')
	pass=0 fail=0 skip=0 missing=0
	for d in $(awk '{print $1}' /tmp/$p.want | sort -u); do
		names=$(awk -v d="$d" '$1 == d {print $2}' /tmp/$p.want | tr '\n' '|' | sed 's/|$//')
		left=$((deadline - $(date +%s)))
		pkg=/tmp/$p.pkg
		: > "$pkg"
		code=
		if [ $left -lt 60 ]; then
			echo "not started: the part's limit of $limit s is spent" > "$pkg"
		else
			reset
			bin=/w/t/$p$(echo "${d#.}" | tr / _).test
			if ! (cd /src && go test -c -tags "$p" -o "$bin" "$d") > "$pkg" 2>&1; then
				echo "build failed" >> "$pkg"
				code=build
			else
				chmod 755 "$bin"
				(cd "/src/$d" && WRIT_ANCHOR_BIN=/w/writ-anchor WRIT_AGENT_BIN=/w/writ-agent WRIT_BIN=/w/writ \
					timeout -s KILL $((left + 30)) "$bin" -test.count=1 -test.timeout "${left}s" -test.run "^($names)\$" -test.v) >> "$pkg" 2>&1
				code=$?
			fi
		fi
		{ echo "== $d: $names"; cat "$pkg"; echo "== $d: exit ${code:-none}"; } >> "$log"
		allpass=1
		for n in $(echo "$names" | tr '|' ' '); do
			r=$(awk -v n="$n" '$1 == "---" && $3 == n {print $2; exit}' "$pkg")
			case $r in
			PASS:) pass=$((pass + 1)) ;;
			FAIL:) fail=$((fail + 1)); allpass=0; problem "$p: $d $n failed" ;;
			SKIP:) skip=$((skip + 1)); allpass=0; problem "$p: $d $n skipped: $(reason "$n" "$pkg")" ;;
			*)
				missing=$((missing + 1)); allpass=0
				case $code in
				build) problem "$p: $d $n not run: the package did not build" ;;
				'') problem "$p: $d $n not started: the part's limit is spent" ;;
				*) problem "$p: $d $n did not run to the end (exit $code)" ;;
				esac
				;;
			esac
		done
		grep -E '^ +--- SKIP: Test[^ ]*/' "$pkg" | while read -r _ _ s _; do
			problem "$p: $d subtest $s skipped: $(reason "$s" "$pkg")"
		done
		sub=$(grep -c -E '^ +--- SKIP: Test[^ ]*/' "$pkg")
		skip=$((skip + sub))
		[ "$sub" -eq 0 ] || allpass=0
		case $code in
		0 | build | '') ;;
		*)
			problem "$p: $d the test binary exited with code $code"
			[ $allpass = 0 ] || fail=$((fail + 1))
			;;
		esac
	done
	st=ok
	if [ "$exp" -eq 0 ] || [ $pass -ne "$exp" ] || [ $fail -ne 0 ] || [ $skip -ne 0 ]; then st=FAIL; fi
	[ "$exp" -ne 0 ] || problem "$p: no tests for the tag"
	record "$p" "$st" "$exp" "$pass" "$fail" "$skip" $(($(date +%s) - t0)) "packages: $(awk '{print $1}' /tmp/$p.want | sort -u | wc -l | tr -d ' '); tags $p; not finished $missing${RUN:+; only tests matching $RUN}"
}

inside() {
	ps -o pid= | tr -d ' ' > /tmp/keep.pids
	export GOFLAGS="-trimpath -buildvcs=false" GOPROXY=off GOTOOLCHAIN=local GOMODCACHE=/gomod GOCACHE=/cache GOMAXPROCS=2 CGO_ENABLED=0
	: > /out/problems.txt
	setup || exit 1
	tagcheck
	for p in $PARTS; do
		case $p in
		unit) unit ;;
		*) part "$p" ;;
		esac
	done
}

case ${1:-} in
inside) inside ;;
*) host ;;
esac

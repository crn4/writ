#!/bin/bash
# usage: tlcsim.sh <module> <depth> <seconds> [init] [extra invariants]
set -u
M=$1 D=$2 SEC=$3 INIT=${4:-init} EXTRA=${5:-}
export JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21} PATH=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21}/bin:$PATH
cd "$(dirname "$0")"
/usr/bin/perl -e 'alarm 120; exec @ARGV' npx quint compile --target=tlaplus --init=$INIT --invariant=allInvS,antitoneStep${EXTRA:+,$EXTRA} $M.qnt > tla/$M.tla 2>/dev/null
pkill -f apalache
P=${M}_foldv_
V=$(grep -A6 '^VARIABLE' tla/$M.tla | grep -oE "^  ${P}[A-Za-z]+$" | tr -d ' ' | paste -sd, -)
cat > tla/MS_$M.tla <<T
---- MODULE MS_$M ----
EXTENDS $M
Antitone == [][${P}narrowing' => ${P}flows' \\subseteq ${P}flows]_<<$V>>
====
T
{ printf 'INIT q_init\nNEXT q_step\nPROPERTY Antitone\nINVARIANT'; for i in invPools invInviteGone invRevoke invIrreversible invRevokedNoEras invPersonal invAuthority invDepth invLimits invRetired $EXTRA; do printf ' %s' ${P}$i; done; echo; } > tla/MS_$M.cfg
cd tla
/usr/bin/perl -e "alarm $SEC; exec @ARGV" java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC -simulate -depth $D -workers ${TLC_WORKERS:-8} -deadlock -metadir meta/tlcs-$M MS_$M.tla > sim-$M-$D-$INIT.log 2>&1
echo "exit=$?"
grep -E 'is violated|exception|traces generated|Finished in' sim-$M-$D-$INIT.log | sed -E 's/cleanv_foldv_|v_[A-Za-z]+_foldv_//g' | head -4

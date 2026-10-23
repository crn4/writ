#!/bin/bash
# usage: tlc.sh <module> <K> <TM> <seconds>
set -u
M=$1 K=$2 TM=$3 SEC=$4
export JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21} PATH=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21}/bin:$PATH
cd "$(dirname "$0")"
/usr/bin/perl -e 'alarm 120; exec @ARGV' npx quint compile --target=tlaplus --invariant=allInvS,antitoneStep $M.qnt > tla/$M.tla 2>/dev/null
pkill -f apalache
P=${M}_foldv_
V=$(grep -A6 '^VARIABLE' tla/$M.tla | grep -oE "^  ${P}[A-Za-z]+$" | tr -d ' ' | paste -sd, -)
cat > tla/MC_$M.tla <<T
---- MODULE MC_$M ----
EXTENDS $M
Bound == ${P}nextId <= $K /\\ ${P}t <= $TM
InvS == ${P}allInvS
Antitone == [][${P}narrowing' => ${P}flows' \\subseteq ${P}flows]_<<$V>>
====
T
printf 'INIT q_init\nNEXT q_step\nINVARIANT InvS\nPROPERTY Antitone\nCONSTRAINT Bound\n' > tla/MC_$M.cfg
cd tla
/usr/bin/perl -e "alarm $SEC; exec @ARGV" java -XX:+UseParallelGC -Xmx6g -cp tla2tools.jar tlc2.TLC -workers 4 -deadlock -cleanup -metadir meta/tlc-$M MC_$M.tla > run-$M-$K-$TM.log 2>&1
echo "exit=$?"
grep -E 'violated|Error:|exception|distinct states|depth of|Finished|No error' run-$M-$K-$TM.log | head -8

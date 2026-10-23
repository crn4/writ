#!/bin/bash
# Quint, TLC and the Apalache libraries needed to run the model through TLC.
set -eu
cd "$(dirname "$0")"
npm ci
mkdir -p tla
[ -f tla/tla2tools.jar ] || curl -sSL -o tla/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
export JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21} PATH=${JAVA_HOME:-/opt/homebrew/opt/openjdk@21}/bin:$PATH
JAR=$(ls ~/.quint/apalache-dist-*/apalache/lib/apalache.jar 2>/dev/null | head -1 || true)
if [ -z "$JAR" ]; then
  /usr/bin/perl -e 'alarm 300; exec @ARGV' npx quint compile --target=tlaplus cleanv.qnt > /dev/null 2>&1 || true
  pkill -f apalache || true
  JAR=$(ls ~/.quint/apalache-dist-*/apalache/lib/apalache.jar | head -1)
fi
unzip -o -j -q "$JAR" tla2sany/StandardModules/Apalache.tla tla2sany/StandardModules/Variants.tla -d tla
echo ok

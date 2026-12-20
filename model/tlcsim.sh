#!/bin/sh
# usage: tlcsim.sh <module> <depth> <seconds> [init] [extra invariants, comma-separated]
# env: TLC_WORKERS (1 to 8, default 4), APALACHE_PORT
# exit 0 when as expected (a v_ module violated, any other module clean with nonzero counters), 1 otherwise,
# 2 on a usage or setup error, 130 when interrupted
exec python3 -I "$(dirname "$0")/tlcrun.py" sim "$@"

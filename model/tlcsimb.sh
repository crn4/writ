#!/bin/sh
# usage: tlcsimb.sh <file.qnt> <module> <depth> <seconds> [workers]
# TLC -simulate of a small model's invariant inv (budget.qnt and the like); tlcsim.sh stays the tool for fold.
# FILE is relative to model/ or absolute. A clean module runs until the time limit (70 to 86400 seconds: TLC prints its
# counters once a minute) and passes only with states and traces counted; a module whose name starts with m (a mutant)
# passes only when TLC reports inv violated. Exit 0 when the verdict is as expected, 1 otherwise, 2 on a usage or setup
# error, 130 when interrupted. The server, TLC and their temporary files are handled by tlcrun.py; APALACHE_PORT
# fixes the server's port.
exec python3 -I "$(dirname "$0")/tlcrun.py" simb "$@"

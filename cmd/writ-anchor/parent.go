package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

const parentEnv = "WRIT_ANCHOR_PARENT"

func parentPID(v string, set bool) (int, bool) {
	pid, err := strconv.Atoi(v)
	return pid, set && err == nil && pid > 1
}

func watchParent(every time.Duration, ppid func() int, gone func()) {
	pid, ok := parentPID(os.LookupEnv(parentEnv))
	if !ok {
		return
	}
	go func() {
		now := ppid()
		for ; now == pid; now = ppid() {
			time.Sleep(every)
		}
		fmt.Fprintf(os.Stderr, "writ-anchor: %s is %d, but the parent process is now %d; exiting\n", parentEnv, pid, now)
		gone()
	}()
}

package main

import (
	"os"
	"strconv"
	"strings"
)

func ours(pid int) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	target, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil || target != exe {
		return false
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(status)) {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "Uid:" {
			return f[2] == "0"
		}
	}
	return false
}

package main

import (
	"strings"

	"golang.org/x/sys/unix"
)

const (
	sysprotoControl = 2
	utunOptIfname   = 2
	maxFD           = 1024
)

func findUTUN() (int, bool) {
	for fd := range maxFD {
		name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
		if err == nil && strings.HasPrefix(name, "utun") {
			return fd, true
		}
	}
	return 0, false
}

//go:build !windows

package main

import "os"

func openTTY() (in, out *os.File, err error) {
	t, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	return t, t, err
}

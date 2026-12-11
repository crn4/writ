//go:build !linux

package proctest

import "os/exec"

func reaped(*exec.Cmd) {}

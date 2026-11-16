//go:build !linux

package anchortest

import "os/exec"

func reaped(*exec.Cmd) {}

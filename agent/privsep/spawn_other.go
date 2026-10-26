//go:build !linux && !darwin

package privsep

import "syscall"

func attr(uint32, uint32) *syscall.SysProcAttr { return nil }

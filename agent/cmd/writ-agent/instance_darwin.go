package main

import (
	"bytes"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func ours(pid int) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || p.Proc.P_pid != int32(pid) || p.Eproc.Ucred.Uid != 0 {
		return false
	}
	args, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return false
	}
	path, ok := procPath(args)
	return ok && same(path, exe)
}

func procPath(args []byte) (string, bool) {
	if len(args) < 5 {
		return "", false
	}
	end := bytes.IndexByte(args[4:], 0)
	if end <= 0 {
		return "", false
	}
	return string(args[4 : 4+end]), true
}

func same(a, b string) bool {
	ra, err := filepath.EvalSymlinks(a)
	if err != nil {
		return false
	}
	rb, err := filepath.EvalSymlinks(b)
	return err == nil && ra == rb
}

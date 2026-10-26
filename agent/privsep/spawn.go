package privsep

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

func Spawn(exe string, args []string, uid, gid uint32, files ...*os.File) (*exec.Cmd, error) {
	if uid == 0 || gid == 0 {
		return nil, ErrRoot
	}
	return start(exe, args, attr(uid, gid), files)
}

func start(exe string, args []string, sys *syscall.SysProcAttr, files []*os.File) (*exec.Cmd, error) {
	if err := seal(); err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, args...)
	cmd.ExtraFiles = files
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = sys
	return cmd, cmd.Start()
}

func Orphaned(every time.Duration, exit func()) {
	parent := os.Getppid()
	go func() {
		for range time.Tick(every) {
			if os.Getppid() != parent {
				exit()
				return
			}
		}
	}()
}

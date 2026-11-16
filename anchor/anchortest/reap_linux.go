package anchortest

import (
	"os/exec"
	"syscall"
)

func reaped(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

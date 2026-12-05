package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/crn4/writ/cli"
)

const (
	agentStatus = "/var/run/writ-agent/status.sock"
	maxStatus   = 1 << 20
)

type system struct{}

func newSystem() cli.System { return system{} }

func (system) Command(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

func (system) AgentStatus() ([]byte, error) {
	path := os.Getenv("WRIT_AGENT_STATUS")
	if path == "" {
		path = agentStatus
	}
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return io.ReadAll(io.LimitReader(c, maxStatus))
}

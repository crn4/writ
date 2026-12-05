package main

import (
	"errors"
	"fmt"
	osexec "os/exec"
	"testing"

	agentmember "github.com/crn4/writ/agent/member"
	"github.com/crn4/writ/agent/run"
)

func TestExitCode(t *testing.T) {
	child := func(code int) error {
		return osexec.Command("/bin/sh", "-c", fmt.Sprintf("exit %d", code)).Run()
	}
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"a member whose pool is retired", fmt.Errorf("%w: %w", run.ErrMemberEnded, agentmember.ErrRetired), 3},
		{"a member after a Regenesis", fmt.Errorf("%w: %w", agentmember.ErrEnded, agentmember.ErrRegenesis), 3},
		{"an error", errors.New("config: bad"), 1},
		{"a member child that stopped for good", childExit(child(3)), 3},
		{"a child that failed", childExit(child(1)), 1},
		{"a child that panicked", childExit(child(2)), 1},
	} {
		if got := exitCode(c.err); got != c.want {
			t.Errorf("%s: exit code %d, want %d", c.name, got, c.want)
		}
	}
	if err := childExit(child(0)); err != nil {
		t.Fatalf("a child that stopped at NotAfter: %v", err)
	}
}

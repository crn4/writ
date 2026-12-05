package main

import (
	"os"
	osexec "os/exec"
	"testing"
)

func TestProcPath(t *testing.T) {
	for _, c := range []struct {
		args []byte
		want string
		ok   bool
	}{
		{append([]byte{1, 0, 0, 0}, "/opt/writ/writ-agent\x00\x00writ-agent\x00"...), "/opt/writ/writ-agent", true},
		{[]byte{1, 0, 0, 0}, "", false},
		{append([]byte{1, 0, 0, 0}, "\x00x"...), "", false},
		{nil, "", false},
	} {
		got, ok := procPath(c.args)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: %q %v", c.args, got, ok)
		}
	}
}

func TestOursRefusesOtherProcesses(t *testing.T) {
	if ours(os.Getpid()) != (os.Geteuid() == 0) {
		t.Fatal("this test process judged wrongly by its uid")
	}
	cmd := osexec.Command("/bin/sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	if ours(cmd.Process.Pid) {
		t.Fatal("another executable counted as the agent")
	}
	if ours(1 << 30) {
		t.Fatal("a missing process counted as the agent")
	}
}

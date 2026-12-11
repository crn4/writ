package main

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/internal/proctest"
)

func TestParentEnvIsTheTestsOne(t *testing.T) {
	if parentEnv != proctest.ParentEnv {
		t.Fatalf("writ-anchor watches %s, the tests set %s", parentEnv, proctest.ParentEnv)
	}
}

func TestParentPID(t *testing.T) {
	for _, c := range []struct {
		v    string
		set  bool
		pid  int
		want bool
	}{
		{"", false, 0, false},
		{"", true, 0, false},
		{"4242", false, 4242, false},
		{"4242", true, 4242, true},
		{"1", true, 1, false},
		{"0", true, 0, false},
		{"-7", true, -7, false},
		{"x", true, 0, false},
		{" 42", true, 0, false},
	} {
		pid, ok := parentPID(c.v, c.set)
		if ok != c.want || ok && pid != c.pid {
			t.Errorf("parentPID(%q, %v) = %d, %v; want %d, %v", c.v, c.set, pid, ok, c.pid, c.want)
		}
	}
}

func TestWatchParent(t *testing.T) {
	for _, c := range []struct {
		name string
		env  string
		set  bool
		ppid int64
		gone bool
	}{
		{"unset", "", false, 1, false},
		{"the parent alive", "4242", true, 4242, false},
		{"the parent gone", "4242", true, 1, true},
		{"reparented to a subreaper", "4242", true, 777, true},
		{"a malformed value", "x", true, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.set {
				t.Setenv(parentEnv, c.env)
			} else {
				t.Setenv(parentEnv, "")
				os.Unsetenv(parentEnv)
			}
			var ppid atomic.Int64
			ppid.Store(4242)
			gone := make(chan struct{}, 1)
			watchParent(time.Millisecond, func() int { return int(ppid.Load()) }, func() { gone <- struct{}{} })
			ppid.Store(c.ppid)
			select {
			case <-gone:
				if !c.gone {
					t.Fatal("exited with its parent alive or unwatched")
				}
			case <-time.After(200 * time.Millisecond):
				if c.gone {
					t.Fatal("kept running after its parent was gone")
				}
				if c.set && c.env == "4242" {
					ppid.Store(1)
					<-gone
				}
			}
		})
	}
}

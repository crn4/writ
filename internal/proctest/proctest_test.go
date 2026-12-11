package proctest

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

func TestFreeBase(t *testing.T) {
	for _, n := range []int{1, 3, 12, 15} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			var bases []int
			for range 20 {
				base := FreeBase(t, n)
				if base < low || base+n > high {
					t.Fatalf("base %d for %d ports outside [%d, %d)", base, n, low, high)
				}
				for _, b := range bases {
					if base < b+n && b < base+n && runtime.GOOS != "windows" {
						t.Fatalf("ranges at %d and %d overlap while both are held", b, base)
					}
				}
				bases = append(bases, base)
				l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+n-1))
				if err != nil {
					t.Fatalf("the last port of a free range: %v", err)
				}
				l.Close()
			}
		})
	}
}

func TestFreeBaseSkipsABoundPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for range 50 {
		got, ok := take(l.Addr().(*net.TCPAddr).Port, 1)
		if ok {
			closeAll(got)
			t.Fatal("a range with a bound port taken")
		}
	}
}

func TestChild(t *testing.T) {
	for _, c := range []struct {
		name string
		env  []string
		want []string
	}{
		{"inherits the environment", nil, append(os.Environ(), ParentEnv+"="+strconv.Itoa(os.Getpid()))},
		{"keeps a set environment", []string{"A=1"}, []string{"A=1", ParentEnv + "=" + strconv.Itoa(os.Getpid())}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("true")
			cmd.Env = c.env
			Child(cmd)
			if !slices.Equal(cmd.Env, c.want) {
				t.Fatalf("env %q, want %q", cmd.Env, c.want)
			}
		})
	}
}

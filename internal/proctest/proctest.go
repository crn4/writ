package proctest

import (
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

const (
	ParentEnv = "WRIT_ANCHOR_PARENT"
	low       = 20000
	high      = 32768
	tries     = 200
)

func Child(cmd *exec.Cmd) {
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, ParentEnv+"="+strconv.Itoa(os.Getpid()))
	reaped(cmd)
}

func FreeBase(t testing.TB, n int) int {
	t.Helper()
	if n < 1 || n >= high-low {
		t.Fatalf("no range of %d ports", n)
	}
	if err := portDirReady(); err != nil {
		t.Fatalf("no free ports: %v", err)
	}
	for range tries {
		base := low + mrand.IntN(high-low-n)
		if held, ok := take(base, n); ok {
			t.Cleanup(func() { closeAll(held) })
			return base
		}
	}
	t.Fatal("no free ports")
	return 0
}

func take(base, n int) ([]io.Closer, bool) {
	var held, probes []io.Closer
	ok := true
	for p := base; p < base+n && ok; p++ {
		var c io.Closer
		if c, ok = lockPort(p); ok {
			held = append(held, c)
			ok = probe(p, &probes)
		}
	}
	closeAll(probes)
	if !ok {
		closeAll(held)
		return nil, false
	}
	return held, true
}

func probe(p int, ls *[]io.Closer) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	*ls = append(*ls, l)
	u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	*ls = append(*ls, u)
	return true
}

func closeAll(cs []io.Closer) {
	for _, c := range cs {
		c.Close()
	}
}

//go:build live

package resolver

import (
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	liveInterface = "writ9"
	liveServer    = "fd01:203:405::7"
	liveAnswer    = "fd01:203:405::99"
)

func liveResponder(t *testing.T, asked *atomic.Int32) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("["+liveServer+"]:53")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			asked.Add(1)
			q := b[:n]
			end := 12
			for q[end] != 0 {
				end += 1 + int(q[end])
			}
			end += 5
			out := append([]byte{}, q[:2]...)
			out = append(out, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0)
			out = append(out, q[12:end]...)
			if q[end-3] == 28 {
				out[7] = 1
				out = append(out, 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16)
				out = append(out, netip.MustParseAddr(liveAnswer).AsSlice()...)
			}
			c.WriteToUDPAddrPort(out, from)
		}
	}()
}

func resolvectl(args ...string) string {
	out, _ := exec.Command("resolvectl", args...).CombinedOutput()
	return string(out)
}

func TestLiveResolved(t *testing.T) {
	var asked atomic.Int32
	liveResponder(t, &asked)
	r, err := NewResolved("/run/dbus/system_bus_socket", liveInterface, []byte("home"), 53, 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr(liveServer)}); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("dns", liveInterface); !strings.Contains(out, liveServer) {
		t.Fatalf("link DNS: %s", out)
	}
	if out := resolvectl("domain", liveInterface); !strings.Contains(out, "~home.internal") {
		t.Fatalf("link domains: %s", out)
	}
	if out := resolvectl("default-route", liveInterface); !strings.Contains(out, "no") {
		t.Fatalf("default route: %s", out)
	}
	if out := resolvectl("query", "-6", "srv.t1.home.internal"); !strings.Contains(out, liveAnswer) {
		t.Fatalf("query: %s", out)
	}
	before := asked.Load()
	resolvectl("query", "example.com")
	if asked.Load() != before {
		t.Fatal("a name outside the network reached the agent")
	}
	if err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	exec.Command("resolvectl", "revert", liveInterface).Run()
	if out := resolvectl("domain", liveInterface); strings.Contains(out, "~home.internal") {
		t.Fatalf("revert kept the link: %s", out)
	}
	if err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("domain", liveInterface); !strings.Contains(out, "~home.internal") {
		t.Fatalf("not integrated again after a reset: %s", out)
	}
	if err := exec.Command("sh", "-c", "kill $(pidof systemd-resolved); sleep 1; rm -rf /run/systemd/resolve/netif; /usr/lib/systemd/systemd-resolved >/dev/null 2>&1 & sleep 2").Run(); err != nil {
		t.Fatal(err)
	}
	if err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("query", "-6", "srv.t1.home.internal"); !strings.Contains(out, liveAnswer) {
		t.Fatalf("query after a restart: %s", out)
	}
	if err := r.SetExit(true); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("domain", liveInterface); !strings.Contains(out, "~.") || !strings.Contains(out, "~home.internal") {
		t.Fatalf("link domains under exit: %s", out)
	}
	if out := resolvectl("default-route", liveInterface); !strings.Contains(out, "yes") {
		t.Fatalf("default route under exit: %s", out)
	}
	before = asked.Load()
	resolvectl("query", "example.com")
	if asked.Load() == before {
		t.Fatal("under exit a name outside the network did not reach the agent")
	}
	if err := r.SetExit(false); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("domain", liveInterface); strings.Contains(out, "~.") {
		t.Fatalf("the routing domain outlived the exit: %s", out)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if out := resolvectl("dns", liveInterface); strings.Contains(out, liveServer) {
		t.Fatalf("the link kept the server after close: %s", out)
	}
}

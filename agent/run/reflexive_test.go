package run

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/probe"
	"golang.zx2c4.com/wireguard/conn"
)

func TestReflexiveHold(t *testing.T) {
	a := netip.MustParseAddrPort("198.51.100.7:51820")
	b := netip.MustParseAddrPort("198.51.100.9:51820")
	sym := netip.MustParseAddrPort("198.51.100.7:40000")
	none := netip.AddrPort{}
	wifi := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}}
	moved := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.7.5")}}}
	type step struct {
		none bool
		got  []netip.AddrPort
		ifcs []reach.Interface
		want netip.AddrPort
		sym  bool
	}
	silent := []netip.AddrPort{none, none, none}
	for _, c := range []struct {
		name  string
		hold  int
		steps []step
	}{
		{name: "silence holds the last address for the hold, then drops it", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a, none}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "an answer restarts the hold", hold: 1, steps: []step{
			{got: []netip.AddrPort{a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: []netip.AddrPort{none, a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "an answer with another address takes effect at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{b, none}, ifcs: wifi, want: b},
			{got: silent, ifcs: wifi, want: b},
		}},
		{name: "a symmetric answer drops the address at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{a, sym}, ifcs: wifi, want: none, sym: true},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "changed interfaces drop the held address", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: silent, ifcs: moved, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "after changed interfaces a new answer is held on the new interfaces", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{b, b}, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: none},
		}},
		{name: "answers without a majority drop the address at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{a, b}, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "a round without reflectors forgets the address", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{none: true, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "nothing is held before the first answer", hold: 2, steps: []step{
			{got: silent, ifcs: wifi, want: none},
			{got: nil, ifcs: wifi, want: none},
		}},
		{name: "a zero hold publishes only answers", hold: 0, steps: []step{
			{got: []netip.AddrPort{a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
		}},
	} {
		var h reflexHold
		for i, s := range c.steps {
			reflectors := len(s.got)
			if s.none {
				reflectors = 0
			}
			got, sym := h.next(reflectors, s.got, s.ifcs, c.hold)
			if got != s.want || sym != s.sym {
				t.Fatalf("%s: round %d gives %v (symmetric %v), want %v (symmetric %v)", c.name, i, got, sym, s.want, s.sym)
			}
		}
	}
}

func TestReflexiveFollowsTheConfiguredHoldAndInterfaces(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var quiet atomic.Bool
	go func() {
		buf := make([]byte, 128)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if nonce, ok := probe.ParseRequest(buf[:n]); ok && !quiet.Load() {
				c.WriteToUDPAddrPort(probe.AppendAnswer(nil, &nonce, from), from)
			}
		}
	}()
	cfg := config.Default()
	cfg.Endpoints.ReflexHold, cfg.Endpoints.Probe = 1, config.Duration(300*time.Millisecond)
	a := &Agent{cfg: cfg, bind: reflex.NewBind(conn.NewStdNetBind(), 2048), plane: plane{log: slog.New(slog.DiscardHandler)}}
	fns, port, err := a.bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.bind.Close() })
	for _, f := range fns {
		go func() {
			n := a.bind.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				if _, err := f(bufs, sizes, eps); err != nil {
					return
				}
			}
		}()
	}
	reflectors := []netip.AddrPort{c.LocalAddr().(*net.UDPAddr).AddrPort()}
	a.reflect.Store(&reflectors)
	self := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	wifi := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}}
	moved := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.7.5")}}}
	for i, s := range []struct {
		quiet bool
		ifcs  []reach.Interface
		want  netip.AddrPort
	}{
		{ifcs: wifi, want: self},
		{quiet: true, ifcs: wifi, want: self},
		{quiet: true, ifcs: wifi},
		{ifcs: wifi, want: self},
		{quiet: true, ifcs: moved},
	} {
		quiet.Store(s.quiet)
		if got := a.reflexive(context.Background(), s.ifcs); got != s.want {
			t.Fatalf("round %d (reflector quiet %v) publishes %v, want %v", i, s.quiet, got, s.want)
		}
	}
}

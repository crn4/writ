package mobile

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/params"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
)

type sink struct {
	mu  sync.Mutex
	got [][]byte
}

func (s *sink) File() *os.File                         { return nil }
func (s *sink) Read([][]byte, []int, int) (int, error) { select {} }
func (s *sink) MTU() (int, error)                      { return 1280, nil }
func (s *sink) Name() (string, error)                  { return "sink", nil }
func (s *sink) Events() <-chan tun.Event               { return nil }
func (s *sink) Close() error                           { return nil }
func (s *sink) BatchSize() int                         { return 1 }
func (s *sink) Write(bufs [][]byte, offset int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range bufs {
		s.got = append(s.got, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (s *sink) answers() map[uint16]dnsmessage.RCode {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[uint16]dnsmessage.RCode{}
	for _, p := range s.got {
		var m dnsmessage.Message
		if len(p) > ipv6Header+udpHeader && m.Unpack(p[ipv6Header+udpHeader:]) == nil {
			out[m.ID] = m.RCode
		}
	}
	return out
}

func TestResolverStates(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	s := DefaultSettings()
	s.DNSInflight, s.DNSWait = 3, config.Duration(slow*300*time.Millisecond)
	r := newResolver(context.Background(), network, []byte("writ"), &s, noChoice)
	dev := &sink{}
	tp := &tap{Device: dev, hooks: r, frames: make(chan *frame, 8), free: make(chan *frame, 8), closed: make(chan struct{})}
	for range 8 {
		tp.free <- &frame{buf: make([]byte, tapOffset+1400)}
	}
	r.attach(tp)
	client := netip.MustParseAddrPort("[fd01:203:405::9]:5353")
	ask := func(id uint16, name string) {
		p := udp6(client.Addr().As16(), netip.AddrPortFrom(VirtualDNS(network), 53), dnsQuery(t, id, name))
		binary.BigEndian.PutUint16(p[40:], client.Port())
		if !r.fromSystem(p) {
			t.Fatalf("%s not taken", name)
		}
	}
	answered := func(id uint16, want dnsmessage.RCode, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		for time.Now().Before(deadline) {
			if rc, ok := dev.answers()[id]; ok {
				if rc != want {
					t.Fatalf("query %d: %v, want %v", id, rc, want)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("query %d not answered within %v", id, within)
	}
	unanswered := func(id uint16) {
		t.Helper()
		if _, ok := dev.answers()[id]; ok {
			t.Fatalf("query %d answered", id)
		}
	}

	ask(1, "example.com.")
	answered(1, dnsmessage.RCodeServerFailure, slow*200*time.Millisecond)
	ask(2, "printer.home.arpa.")
	answered(2, dnsmessage.RCodeServerFailure, slow*200*time.Millisecond)
	ask(3, "srv.t1.writ.internal.")
	answered(3, dnsmessage.RCodeServerFailure, slow*200*time.Millisecond)
	if len(tp.frames) != 0 {
		t.Fatal("a query was sent into the tunnel without a gateway")
	}
	free := func() {
		t.Helper()
		deadline := time.Now().Add(slow * 2 * time.Second)
		for len(r.slots) != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%d slots still taken", len(r.slots))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	free()

	r.up.Store(&upstream{servers: []netip.Addr{netip.MustParseAddr("10.15.12.100")}, src: netip.MustParseAddr("100.64.0.3")})
	start := time.Now()
	ask(10, "jira.corp.example.")
	ask(10, "jira.corp.example.")
	ask(11, "other.corp.example.")
	ask(12, "third.corp.example.")
	ask(13, "fourth.corp.example.")
	ask(20, "srv.t1.writ.internal.")
	answered(20, dnsmessage.RCodeServerFailure, slow*100*time.Millisecond)
	unanswered(10)
	answered(10, dnsmessage.RCodeServerFailure, slow*time.Second)
	answered(11, dnsmessage.RCodeServerFailure, slow*time.Second)
	answered(12, dnsmessage.RCodeServerFailure, slow*time.Second)
	if d := time.Since(start); d < slow*250*time.Millisecond {
		t.Fatalf("a silent gateway answered after %v, before its wait", d)
	}
	if len(tp.frames) != 3 {
		t.Fatalf("%d queries sent to the gateway, want 3: a repeat and a query over the limit are dropped", len(tp.frames))
	}
	time.Sleep(slow * 50 * time.Millisecond)
	unanswered(13)
	if g := r.gatewayStats(); g == nil || g.Asked != 3 || g.Late != 3 || g.Answered != 0 || g.LateAt < start.Unix() || g.OKAt != 0 {
		t.Fatalf("counters %+v", g)
	}
	free()
	r.mu.Lock()
	left := len(r.asking)
	r.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d queries still marked as asked", left)
	}
	ask(10, "jira.corp.example.")
	deadline := time.Now().Add(slow * time.Second)
	for len(tp.frames) != 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(tp.frames) != 4 {
		t.Fatal("a query asked again after its failure was not relayed")
	}
}

func TestResolverStatesUnsentIsLate(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	s := DefaultSettings()
	s.DNSInflight, s.DNSWait = 3, config.Duration(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newResolver(ctx, network, []byte("writ"), &s, noChoice)
	dev := &sink{}
	tp := &tap{Device: dev, hooks: r, frames: make(chan *frame, 8), free: make(chan *frame, 8), closed: make(chan struct{})}
	r.attach(tp)
	r.up.Store(&upstream{servers: []netip.Addr{netip.MustParseAddr("10.15.12.100")}, src: netip.MustParseAddr("100.64.0.3")})
	client := netip.MustParseAddrPort("[fd01:203:405::9]:5353")
	ask := func(id uint16, name string) {
		t.Helper()
		p := udp6(client.Addr().As16(), netip.AddrPortFrom(VirtualDNS(network), 53), dnsQuery(t, id, name))
		binary.BigEndian.PutUint16(p[40:], client.Port())
		if !r.fromSystem(p) {
			t.Fatalf("%s not taken", name)
		}
	}
	failed := func(id uint16) {
		t.Helper()
		for deadline := time.Now().Add(slow * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if rc, ok := dev.answers()[id]; ok {
				if rc != dnsmessage.RCodeServerFailure {
					t.Fatalf("query %d: %v", id, rc)
				}
				return
			}
		}
		t.Fatalf("query %d not answered", id)
	}
	start := time.Now().Unix()
	ask(1, "jira.corp.example.")
	failed(1)
	if g := r.gatewayStats(); g == nil || g.Asked != 1 || g.Late != 1 || g.LateAt < start || len(tp.frames) != 0 {
		t.Fatalf("a query the tap could not take: %+v, %d sent", g, len(tp.frames))
	}
	tp.free <- &frame{buf: make([]byte, tapOffset+1400)}
	r.mu.Lock()
	for port := firstPort; port < 65536; port++ {
		r.pending[uint16(port)] = &inflight{}
	}
	r.mu.Unlock()
	r.stats.lateAt.Store(0)
	ask(2, "other.corp.example.")
	failed(2)
	if g := r.gatewayStats(); g.Asked != 2 || g.Late != 2 || g.LateAt < start || len(tp.frames) != 0 {
		t.Fatalf("a query without a free port: %+v, %d sent", g, len(tp.frames))
	}
	r.mu.Lock()
	clear(r.pending)
	r.mu.Unlock()
	ask(3, "third.corp.example.")
	for deadline := time.Now().Add(slow * time.Second); len(tp.frames) == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
	}
	if g := r.gatewayStats(); len(tp.frames) != 1 || g.Asked != 3 || g.Late != 2 {
		t.Fatalf("a query sent to the gateway: %+v, %d sent", g, len(tp.frames))
	}
}

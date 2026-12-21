package run

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/probe"
)

type published struct {
	start, end time.Time
	addrs      []netip.AddrPort
}

type recordingAnchor struct {
	mu    sync.Mutex
	got   []published
	block time.Duration
}

func (r *recordingAnchor) Publish(ctx context.Context, b []byte) error {
	p := published{start: time.Now()}
	if rec, err := endpoint.DecodeRecord(b); err == nil {
		p.addrs = rec.Addrs()
	}
	r.mu.Lock()
	block := r.block
	r.block = 0
	r.mu.Unlock()
	if block > 0 {
		select {
		case <-time.After(block):
		case <-ctx.Done():
		}
	}
	p.end = time.Now()
	r.mu.Lock()
	r.got = append(r.got, p)
	r.mu.Unlock()
	return nil
}

func (r *recordingAnchor) Query(context.Context, []byte) ([]byte, error) { return nil, nil }

func (r *recordingAnchor) since(n int) []published {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n >= len(r.got) {
		return nil
	}
	return slices.Clone(r.got[n:])
}

func (r *recordingAnchor) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

func TestEndpointRoundsFollowTheTickAndTheGap(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})), NodeLimit: 3, DeviceLimit: 3, FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)

	var mu sync.Mutex
	addr := netip.MustParseAddr("10.77.0.1")
	prev := listInterfaces
	listInterfaces = func() ([]reach.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		return []reach.Interface{{Name: "en7", Up: true, Addrs: []netip.Addr{addr}}}, nil
	}
	t.Cleanup(func() { listInterfaces = prev })

	interval, gap := 6*time.Second, 500*time.Millisecond
	n := newNode(t, c, gen)
	n.cfg.Endpoints.Interval, n.cfg.Endpoints.Gap, n.cfg.Endpoints.Switch = config.Duration(interval), config.Duration(gap), config.Duration(time.Hour)
	n.cfg.Endpoints.Timeout, n.cfg.Endpoints.Discover = config.Duration(4*interval), true
	if err := n.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	n.start()
	defer n.stop()
	within(t, 60*time.Second, "fresh", func() bool { return n.status().Fresh })
	d, _ := enrollDraft(ad, n, "n")
	b, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, b)
	fake := &recordingAnchor{}
	n.agent.reach.SetAnchors([]reach.Anchor{fake})
	within(t, 60*time.Second, "endpoint rounds", func() bool { return fake.count() >= 2 })

	port := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.2"), n.cfg.Tunnel.ListenPort)
	from := fake.count()
	mu.Lock()
	addr = port.Addr()
	mu.Unlock()
	start := time.Now()
	within(t, interval+3*time.Second, "the new interface address in a record of the next tick's round", func() bool {
		for _, p := range fake.since(from) {
			if slices.Contains(p.addrs, port) {
				return true
			}
		}
		return false
	})
	t.Logf("the new interface address published %v after the change (interval %v)", time.Since(start), interval)

	fake.mu.Lock()
	fake.block = interval + 500*time.Millisecond
	fake.mu.Unlock()
	from = fake.count()
	within(t, 3*interval, "a round held across a tick", func() bool {
		ps := fake.since(from)
		return len(ps) > 0 && ps[0].end.Sub(ps[0].start) >= interval
	})
	held := fake.since(from)[0]
	within(t, gap+3*time.Second, "the round of the tick that came during the held round, right after the gap", func() bool { return len(fake.since(from)) >= 2 })
	t.Logf("the next round started %v after the held one ended (gap %v, interval %v)", fake.since(from)[1].start.Sub(held.end), gap, interval)

	rc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	var quiet atomic.Bool
	go func() {
		buf := make([]byte, 128)
		for {
			k, src, err := rc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if nonce, ok := probe.ParseRequest(buf[:k]); ok && !quiet.Load() {
				rc.WriteToUDPAddrPort(probe.AppendAnswer(nil, &nonce, src), src)
			}
		}
	}()
	reflectors := []netip.AddrPort{rc.LocalAddr().(*net.UDPAddr).AddrPort()}
	n.agent.reflect.Store(&reflectors)
	self := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.cfg.Tunnel.ListenPort)
	from = fake.count()
	within(t, 2*interval, "the reflexive address in a record", func() bool {
		return slices.ContainsFunc(fake.since(from), func(p published) bool { return slices.Contains(p.addrs, self) })
	})
	quiet.Store(true)
	third := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.3"), n.cfg.Tunnel.ListenPort)
	from = fake.count()
	mu.Lock()
	addr = third.Addr()
	mu.Unlock()
	var moved published
	within(t, 2*interval, "a record with the newer interface address", func() bool {
		for _, p := range fake.since(from) {
			if slices.Contains(p.addrs, third) {
				moved = p
				return true
			}
		}
		return false
	})
	if slices.Contains(moved.addrs, self) {
		t.Fatalf("a silent round on other interfaces still publishes the reflexive address: %v", moved.addrs)
	}
}

type attempt struct {
	at    time.Time
	addrs []netip.AddrPort
	err   error
}

type watchedAnchor struct {
	reach.Anchor
	mu  sync.Mutex
	got []attempt
}

func (w *watchedAnchor) Publish(ctx context.Context, b []byte) error {
	err := w.Anchor.Publish(ctx, b)
	a := attempt{at: time.Now(), err: err}
	if rec, derr := endpoint.DecodeRecord(b); derr == nil {
		a.addrs = rec.Addrs()
	}
	w.mu.Lock()
	w.got = append(w.got, a)
	w.mu.Unlock()
	return err
}

func (w *watchedAnchor) attempts() []attempt {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.got)
}

func TestAddressChangeRightAfterAPublishReachesTheAnchorByTheNextTick(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})), NodeLimit: 3, DeviceLimit: 3, FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)

	var mu sync.Mutex
	addr := netip.MustParseAddr("10.77.0.1")
	prev := listInterfaces
	listInterfaces = func() ([]reach.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		return []reach.Interface{{Name: "en7", Up: true, Addrs: []netip.Addr{addr}}}, nil
	}
	t.Cleanup(func() { listInterfaces = prev })

	interval, check := 20*time.Second, 8*time.Second
	n := newNode(t, c, gen)
	n.cfg.Endpoints.Interval, n.cfg.Endpoints.Switch, n.cfg.Endpoints.Discover = config.Duration(interval), config.Duration(check), true
	if err := n.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	n.start()
	defer n.stop()
	within(t, 60*time.Second, "fresh", func() bool { return n.status().Fresh })
	d, _ := enrollDraft(ad, n, "n")
	b, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, b)
	w := &watchedAnchor{Anchor: reach.NewHTTP(c.URL(0), n.agent.http, n.cfg.Endpoints.MaxAnswer)}
	n.agent.reach.SetAnchors([]reach.Anchor{w})
	var accepted time.Time
	within(t, 3*interval, "a record taken by the anchor", func() bool {
		as := w.attempts()
		if len(as) > 0 && as[len(as)-1].err == nil {
			accepted = as[len(as)-1].at
			return true
		}
		return false
	})

	moved := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.2"), n.cfg.Tunnel.ListenPort)
	mu.Lock()
	addr = moved.Addr()
	mu.Unlock()
	change := time.Now()
	from := len(w.attempts())
	var taken time.Time
	within(t, interval+check+5*time.Second, "the new address taken by the anchor", func() bool {
		for _, a := range w.attempts()[from:] {
			if a.err == nil && slices.Contains(a.addrs, moved) {
				taken = a.at
				return true
			}
		}
		return false
	})
	refused := 0
	for _, a := range w.attempts()[from:] {
		if a.err != nil && slices.Contains(a.addrs, moved) {
			refused++
			t.Logf("refused %v after the change (%v after the last taken record): %v", a.at.Sub(change), a.at.Sub(accepted), a.err)
		}
	}
	t.Logf("the new address taken %v after the change (%v after the last taken record), %d refused attempts; interval %v", taken.Sub(change), taken.Sub(accepted), refused, interval)
}

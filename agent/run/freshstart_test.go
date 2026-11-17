package run

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func since(t *testing.T, start time.Time, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	d := time.Since(start)
	t.Logf("%s: %v after start", what, d)
	return d
}

type phases struct {
	names []string
	at    []time.Duration
	stop  chan struct{}
	done  chan struct{}
}

func (n *node) phases(to *node, start time.Time) *phases {
	p := &phases{names: []string{"fresh", "plan", "endpoint", "sent", "handshake"}, stop: make(chan struct{}), done: make(chan struct{})}
	p.at = make([]time.Duration, len(p.names))
	wg := to.keys.WireGuardPublic()
	a := n.agent
	go func() {
		defer close(p.done)
		var raw []tunnel.Stat
		sample := func() {
			st := a.d.Status()
			raw, _ = a.tun.Stats(raw[:0])
			var peer *tunnel.Stat
			for i := range raw {
				if raw[i].WireGuard == wg {
					peer = &raw[i]
				}
			}
			now := []bool{st.Fresh, st.Up && peer != nil, peer != nil && peer.Endpoint != "", peer != nil && peer.Tx > 0, peer != nil && !peer.Last.IsZero()}
			for i, ok := range now {
				if ok && p.at[i] == 0 {
					p.at[i] = time.Since(start)
				}
			}
		}
		for {
			sample()
			select {
			case <-p.stop:
				sample()
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	return p
}

func (p *phases) report(t *testing.T, what string, access time.Duration) {
	t.Helper()
	close(p.stop)
	<-p.done
	var b strings.Builder
	for i, name := range p.names {
		fmt.Fprintf(&b, " %s %v,", name, p.at[i].Round(time.Millisecond))
	}
	t.Logf("%s:%s access %v", what, b.String(), access.Round(time.Millisecond))
}

func savedRound(t *testing.T, n *node) fresh.RuleState {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, "fresh"))
	if err != nil {
		return fresh.RuleState{}
	}
	s, err := fresh.DecodeRuleState(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFreshAtStart(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	if race {
		t.Skip("measures how soon an agent is fresh and reaches its peer, which the race detector slows several times")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	gen := writeGenesis(t, &c.G)
	srv, cli := newNode(t, c, gen), newNode(t, c, gen)
	for _, n := range []*node{srv, cli} {
		n.cfg.Freshness.TTL, n.cfg.Freshness.Slack = config.Duration(30*time.Second), config.Duration(10*time.Second)
		n.cfg.Endpoints.Interval = config.Default().Endpoints.Interval
		if err := n.cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	srv.start()
	defer srv.stop()
	start := time.Now()
	cli.start()
	first := since(t, start, 10*time.Second, "first start fresh", func() bool { return cli.status().Fresh })
	if s := savedRound(t, cli); !s.Grant.OK {
		t.Fatalf("the first round saved no grant: %+v", s)
	}
	within(t, 30*time.Second, "server fresh", func() bool { return srv.status().Fresh })

	for _, e := range []struct {
		n    *node
		name string
	}{{srv, "srv"}, {cli, "cli"}} {
		d, _ := enrollDraft(ad, e.n, e.name)
		b, err := control.Sign(e.n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	submit(c, allow.Append(nil))
	srv.serve(22)
	within(t, 60*time.Second, "reached after enrollment", func() bool { return cli.reaches(srv, 22) })
	within(t, 30*time.Second, "a saved grant", func() bool { return savedRound(t, cli).Grant.OK })

	access := func(what string, watch, peer *node, start time.Time, limit time.Duration) time.Duration {
		t.Helper()
		ph := watch.phases(peer, start)
		d := since(t, start, limit, what, func() bool { return cli.reaches(srv, 22) })
		ph.report(t, what, d)
		return d
	}
	down := time.Second
	reboot := func(n *node) {
		n.stop()
		time.Sleep(down)
		s := savedRound(t, n)
		s.Boot[0] ^= 0xff
		if err := os.WriteFile(filepath.Join(n.cfg.Dir, "fresh"), s.Append(nil), 0o600); err != nil {
			t.Fatal(err)
		}
		n.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	}

	cli.stop()
	cli.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	start = time.Now()
	cli.start()
	access("access after a restart", cli, srv, start, 10*time.Second)

	reboot(cli)
	start = time.Now()
	cli.start()
	freshReboot := since(t, start, 10*time.Second, "fresh after a reboot", func() bool { return cli.status().Fresh })
	if s := savedRound(t, cli); !s.Grant.OK || s.Grant.Base.Boot != s.Boot {
		t.Fatalf("fresh after a reboot without a grant of this boot: %+v", s)
	}
	rebootAccess := access("access after a reboot", cli, srv, start, 10*time.Second)

	cli.stop()
	cli.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	start = time.Now()
	cli.start()
	freshRestart := since(t, start, 10*time.Second, "fresh after a restart right after a reboot", func() bool { return cli.status().Fresh })

	firstStart := func() {
		cli.stop()
		time.Sleep(down)
		cli.cfg.Dir = t.TempDir()
		cli.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	}
	firstStart()
	start = time.Now()
	cli.start()
	since(t, start, 10*time.Second, "fresh on the first start of an enrolled node", func() bool { return cli.status().Fresh })
	firstAccess := access("access on the first start of an enrolled node", cli, srv, start, 10*time.Second)

	firstStart()
	gap := time.Duration(cli.cfg.Endpoints.Gap)
	done := refused(t, cli, srv, 5*gap/3)
	start = time.Now()
	cli.start()
	defer cli.stop()
	access(fmt.Sprintf("access on a first start whose queries the anchors refuse for %v", 5*gap/3), cli, srv, start, 3*gap+2*time.Second)
	<-done

	reboot(srv)
	start = time.Now()
	srv.start()
	srv.serve(22)
	access("access to a rebooted server, server side", srv, cli, start, 10*time.Second)

	if limit := 3 * time.Second; first > limit || freshReboot > limit || freshRestart > limit {
		t.Fatalf("fresh %v after the first start, %v after a reboot and %v after a restart right after it, not within %v", first, freshReboot, freshRestart, limit)
	}
	if limit := 2 * time.Second; firstAccess > limit || rebootAccess > limit {
		t.Fatalf("access %v after the first start and %v after a reboot, not within %v", firstAccess, rebootAccess, limit)
	}
}

func refused(t *testing.T, n, via *node, d time.Duration) chan struct{} {
	t.Helper()
	h, hash, err := via.agent.chain.Trusted()
	if err != nil {
		t.Fatal(err)
	}
	q := endpoint.Query{Node: n.keys.NodePublic(), Height: h, HeaderHash: hash, Targets: []op.KeyID{via.keys.NodePublic().ID()}}
	if err := q.Sign(&n.keys.Node, via.agent.chainID, rand.Reader); err != nil {
		t.Fatal(err)
	}
	b := q.Append(nil)
	ctx, cancel := context.WithTimeout(context.Background(), d+5*time.Second)
	anchors := make([]*reach.HTTP, len(n.cfg.Anchors))
	for i, an := range n.cfg.Anchors {
		anchors[i] = reach.NewHTTP(an.URL, via.agent.http, 1<<20)
		if _, err := anchors[i].Query(ctx, b); err != nil {
			cancel()
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			for _, an := range anchors {
				an.Query(ctx, b)
			}
		}
	}()
	return done
}

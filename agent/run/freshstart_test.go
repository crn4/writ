package run

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/anchor/anchortest"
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

func savedRound(t *testing.T, n *node) fresh.Saved {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, "fresh"))
	if err != nil {
		return fresh.Saved{}
	}
	s, err := fresh.DecodeSaved(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFreshAtStart(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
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
		if err := n.cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	srv.start()
	defer srv.stop()
	start := time.Now()
	cli.start()
	first := since(t, start, 10*time.Second, "first start fresh", func() bool { return cli.status().Fresh })
	if s := savedRound(t, cli); !s.OK || s.Checked {
		t.Fatalf("the first round was not a wall-checked one: %+v", s)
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
	within(t, 30*time.Second, "a checked saved round", func() bool { return savedRound(t, cli).Checked })

	cli.stop()
	s := savedRound(t, cli)
	s.Boot[0] ^= 0xff
	if err := os.WriteFile(filepath.Join(cli.cfg.Dir, "fresh"), s.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	cli.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	start = time.Now()
	cli.start()
	reboot := since(t, start, 10*time.Second, "fresh after a reboot", func() bool { return cli.status().Fresh })
	if s := savedRound(t, cli); s.Checked {
		t.Fatalf("fresh after a reboot without a wall-checked round: %+v", s)
	}
	since(t, start, 60*time.Second, "reached after a reboot", func() bool { return cli.reaches(srv, 22) })

	cli.stop()
	cli.cfg.Dir = t.TempDir()
	cli.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	start = time.Now()
	cli.start()
	since(t, start, 10*time.Second, "fresh on the first start of an enrolled node", func() bool { return cli.status().Fresh })
	since(t, start, 60*time.Second, "reached on the first start of an enrolled node", func() bool { return cli.reaches(srv, 22) })
	defer cli.stop()
	if limit := 3 * time.Second; first > limit || reboot > limit {
		t.Fatalf("fresh %v after the first start and %v after a reboot, not within %v", first, reboot, limit)
	}
}

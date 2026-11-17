package run

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fresh"
)

func TestFreshAfterAnchorReboot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	const renewal, commitMS = 10, 1000
	c := anchortest.NewPaced(t, anchorBin, 1, "127.0.0.1", anchortest.FreeBase(t, 1), renewal, commitMS)
	c.WaitHeight(0, 2)
	srv := newNode(t, c, writeGenesis(t, &c.G))
	srv.cfg.Freshness = config.Default().Freshness
	srv.cfg.Freshness.TTL = config.Duration(2*time.Duration(srv.cfg.Freshness.Slack) + 4*time.Second)
	if err := srv.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv.start()
	within(t, 60*time.Second, "fresh before the reboot", func() bool { return srv.status().Fresh })
	within(t, 90*time.Second, "a checked saved round before the reboot", func() bool { return savedRound(t, srv).Grant.OK })
	srv.stop()
	c.Kill(0)
	time.Sleep(time.Duration(srv.cfg.Freshness.Slack) + 5*time.Second)
	s := savedRound(t, srv)
	s.Boot[0] ^= 0xff
	if err := os.WriteFile(filepath.Join(srv.cfg.Dir, "fresh"), s.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	c.Start(0)
	srv.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
	srv.start()
	defer srv.stop()
	rpc := c.Client(0)
	head := func() (int64, time.Time) {
		b, err := rpc.Block(context.Background(), nil)
		if err != nil {
			return 0, time.Time{}
		}
		return b.Block.Height, b.Block.Time
	}
	current := since(t, start, 40*time.Second, "the anchor's first block with a time after its start", func() bool {
		_, at := head()
		return !at.Before(start)
	})
	fresh := since(t, start, 40*time.Second, "fresh after the reboot", func() bool { return srv.status().Fresh })

	h, _ := head()
	seen := start.Add(current)
	c.WaitHeight(0, h+1)
	if gap := time.Since(seen); gap < renewal*time.Second-time.Second {
		t.Fatalf("the block after the first current one came %v after it, before the empty block interval", gap)
	}
	if limit := renewal * time.Second; current > limit || fresh > limit {
		t.Fatalf("a current block %v and freshness %v after the anchor's start, not within %v", current, fresh, limit)
	}
}

func TestFreshRestartWithinBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	const renewal, commitMS = 10, 1000
	c := anchortest.NewPaced(t, anchorBin, 1, "127.0.0.1", anchortest.FreeBase(t, 1), renewal, commitMS)
	c.WaitHeight(0, 2)
	srv := newNode(t, c, writeGenesis(t, &c.G))
	srv.cfg.Freshness = config.Default().Freshness
	srv.cfg.Freshness.TTL = config.Duration(2*time.Duration(srv.cfg.Freshness.Slack) + 4*time.Second)
	if err := srv.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rpc := c.Client(0)
	head := func() uint64 {
		b, err := rpc.Block(context.Background(), nil)
		if err != nil {
			return 0
		}
		return uint64(b.Block.Height)
	}
	srv.start()
	defer func() { srv.stop() }()
	within(t, 90*time.Second, "a checked saved round", func() bool { return savedRound(t, srv).Grant.OK })
	for attempt := range 4 {
		before := savedRound(t, srv)
		var s fresh.RuleState
		within(t, 90*time.Second, "a new saved round", func() bool { s = savedRound(t, srv); return !bytes.Equal(s.Append(nil), before.Append(nil)) })
		if !s.Grant.OK || head() != s.Grant.Height {
			continue
		}
		srv.stop()
		srv.parent = &fakeParent{udp: make(chan netip.AddrPort, 1)}
		start := time.Now()
		srv.start()
		d := since(t, start, 2*renewal*time.Second, "fresh after a restart within one block", func() bool { return srv.status().Fresh })
		if h := head(); h != s.Grant.Height {
			t.Logf("attempt %d: a block came before freshness (head %d, saved %d)", attempt, h, s.Grant.Height)
			continue
		}
		if limit := 2 * time.Second; !race && d > limit {
			t.Fatalf("fresh %v after a restart within one block, not within %v", d, limit)
		}
		return
	}
	t.Fatal("no restart within one block in 4 attempts")
}

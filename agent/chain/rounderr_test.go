package chain

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/roster/rostertest"
)

func TestRoundKeepsItsErrorBesideAFailedSettle(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	_, _, endpoints, err := c.links(c.Roster())
	if err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Rule: d.Freshness.Rule(d.Light.TrustPeriod), Timeout: time.Second, Drift: time.Minute,
		SavePath: filepath.Join(t.TempDir(), "missing", freshFile)}, endpoints, nil, c.Sets, clock.System{}, time.Now); err != nil {
		t.Fatal(err)
	}
	rc.Upgrade(t, l)
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	c.Settings.MaxAnswer = 0
	stopped, stop := context.WithCancel(context.Background())
	stop()
	keys, err := gate.Anchors(l.State())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Round(stopped, keys, l.Height); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "anchors") {
		t.Fatalf("the round's own error beside a failed settle: %v", err)
	}
}

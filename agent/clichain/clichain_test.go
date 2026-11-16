package clichain

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/roster/rostertest"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err         error
		unreachable bool
		hint        bool
	}{
		{errors.New("connection refused"), true, false},
		{follow.ErrBlock, true, false},
		{follow.ErrSource, true, false},
		{fmt.Errorf("%w: %w", follow.ErrDiverged, follow.ErrWithheld), false, false},
		{ledger.ErrBroken, false, false},
		{follow.ErrConflict, false, false},
		{follow.ErrRoot, false, false},
		{fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrWithheld), true, false},
		{follow.ErrNoHeads, true, false},
		{follow.ErrOld, false, true},
		{follow.ErrExpired, false, true},
	} {
		err := classify(c.err)
		if !errors.Is(err, c.err) || errors.Is(err, cli.ErrUnreachable) != c.unreachable || strings.Contains(err.Error(), "writ chain trust") != c.hint {
			t.Fatalf("%v: %v", c.err, err)
		}
	}
}

func TestAgedHome(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	rc.Pass(t, l, 1)
	home := time.Unix(int64(l.Time()), 0)
	unreachable := fmt.Errorf("%w: no anchor answered", cli.ErrUnreachable)
	for _, c := range []struct {
		name string
		now  time.Time
		err  error
		hint bool
	}{
		{"unreachable, the home within the tenure", home.Add(30 * 24 * time.Hour), unreachable, false},
		{"unreachable, the home older than the tenure", home.Add(30*24*time.Hour + time.Second), unreachable, true},
		{"another error, the home older than the tenure", home.Add(60 * 24 * time.Hour), follow.ErrConflict, false},
	} {
		ch := &Chain{Now: func() time.Time { return c.now }}
		err := ch.aged(l, c.err)
		if !errors.Is(err, c.err) || strings.Contains(err.Error(), "writ chain init -genesis FILE -rpc URLS -trust HEIGHT:HASH") != c.hint {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestRosterOfTheHome(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	rc.Upgrade(t, l)
	rpc := []string{"https://198.51.100.1:26660"}
	if got := rosterOf(l, rpc); !slices.Equal(got, rpc) {
		t.Fatalf("the genesis anchor: %q", got)
	}
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	if got := rosterOf(l, rpc); !slices.Equal(got, append(rpc, "https://203.0.113.2:443")) {
		t.Fatalf("an added anchor: %q", got)
	}
	rc.Pass(t, l, 31*params.Day)
	rc.Change(t, l, []string{"a"})
	if got := rosterOf(l, rpc); !slices.Equal(got, []string{"https://203.0.113.2:443"}) {
		t.Fatalf("rpc holding only the removed anchor: %q", got)
	}
}

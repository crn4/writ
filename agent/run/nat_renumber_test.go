//go:build nat && linux

package run

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchor"
)

func moves(ms []move, from time.Time) string {
	var b strings.Builder
	for _, m := range ms {
		fmt.Fprintf(&b, " %.1fs:%s", m.at.Sub(from).Seconds(), m.addr)
	}
	return b.String()
}

func TestNATRenumberUnderALiveSession(t *testing.T) {
	window := time.Duration(config.Default().Endpoints.Gap) / 2
	st := natStandTuned(t, func(tn *anchor.Testnet) { tn.PublishMS = window.Milliseconds() })
	a, b := newSite(t, "s0", 31, portRestricted, false), newSite(t, "t0", 32, portRestricted, false)
	cli, srv := natNode(t, st.c, st.gen, st.via), natNode(t, st.c, st.gen, st.via)
	cli.cfg.Endpoints.PublishGap = config.Duration(window)
	for i := range st.c.TN.Anchors {
		nc, err := anchor.LoadNodeConfig(st.c.TN.Home(i))
		if err != nil {
			t.Fatal(err)
		}
		if refused := time.Duration(nc.Endpoints.PublishIntervalMS) * time.Millisecond; refused >= time.Duration(cli.cfg.Endpoints.Gap) {
			t.Fatalf("anchor %d refuses records for %v, not less than the client's round gap %v", i, refused, time.Duration(cli.cfg.Endpoints.Gap))
		}
	}
	rounds := time.Duration(cli.cfg.Endpoints.Interval) + time.Duration(srv.cfg.Endpoints.Interval)
	moveLimit, afterMove := rounds+time.Second, tunnel.RepeatHandshake+sampleLag
	t.Logf("the server on the new address wanted within %v, the flow within %v after the server's move", moveLimit, afterMove)
	srvChild := spawn(t, srv, "h"+b.name, "")
	cliChild := spawn(t, cli, "h"+a.name, srv.addr.String())
	within(t, 60*time.Second, "fresh", func() bool { return status(t, cli).Fresh && status(t, srv).Fresh })
	st.enroll(srv, "rsrv", "srv")
	st.enroll(cli, "rcli", "cli")
	start := time.Now()
	within(t, 60*time.Second, "direct flow", func() bool {
		s, ok := cliChild.latest()
		return ok && s.at.After(start) && !s.relayed
	})
	time.Sleep(10 * time.Second)
	a.renumber(t)
	moved := time.Now()
	deadline := moved.Add(4 * time.Minute)
	var at, last time.Time
	for at.IsZero() {
		for _, m := range srvChild.movesAfter(moved, cli) {
			if strings.HasPrefix(m.addr, a.wan+":") {
				at, last = m.at, m.last
				break
			}
		}
		if at.IsZero() && time.Now().After(deadline) {
			t.Fatalf("the server did not move to the client's new address %s within %v; client moves%s, server moves%s", a.wan, 4*time.Minute, moves(cliChild.movesAfter(moved, srv), moved), moves(srvChild.movesAfter(moved, cli), moved))
		}
		time.Sleep(50 * time.Millisecond)
	}
	for !cliChild.reachedAfter(moved.Add(time.Second)) {
		if time.Now().After(deadline) {
			t.Fatalf("no flow within %v after the client's public address changed; client moves%s, server moves%s", 4*time.Minute, moves(cliChild.movesAfter(moved, srv), moved), moves(srvChild.movesAfter(moved, cli), moved))
		}
		time.Sleep(200 * time.Millisecond)
	}
	if last.IsZero() {
		t.Logf("the server's last completed handshake with the client seen before it moved to the new address: none")
	} else {
		t.Logf("the server's last completed handshake with the client seen before it moved to the new address was %.1fs old", at.Sub(last).Seconds())
	}
	flowLimit := at.Sub(moved) + afterMove
	ss := cliChild.between(moved, time.Now())
	back := ss[0].at.Sub(moved)
	t.Logf("server on the new address %.1fs (want at most %v), flow back %.1fs (want at most %v) after the client's public address changed, relayed %v; client moves%s, server moves%s",
		at.Sub(moved).Seconds(), moveLimit, back.Seconds(), flowLimit.Round(100*time.Millisecond), ss[0].relayed, moves(cliChild.movesAfter(moved, srv), moved), moves(srvChild.movesAfter(moved, cli), moved))
	if at.Sub(moved) > moveLimit {
		t.Errorf("the server moved to the client's new address %.1fs after it changed, want at most %v", at.Sub(moved).Seconds(), moveLimit)
	}
	if back > flowLimit {
		t.Errorf("flow back %.1fs after the client's public address changed, want at most %v", back.Seconds(), flowLimit.Round(100*time.Millisecond))
	}
}

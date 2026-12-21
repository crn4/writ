//go:build nat && linux

package run

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func moves(ms []move, from time.Time) string {
	var b strings.Builder
	for _, m := range ms {
		fmt.Fprintf(&b, " %.1fs:%s", m.at.Sub(from).Seconds(), m.addr)
	}
	return b.String()
}

func TestNATRenumberUnderALiveSession(t *testing.T) {
	st := natStand(t)
	const limit = 60 * time.Second
	a, b := newSite(t, "s0", 31, portRestricted, false), newSite(t, "t0", 32, portRestricted, false)
	cli, srv := natNode(t, st.c, st.gen, st.via), natNode(t, st.c, st.gen, st.via)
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
	for !cliChild.reachedAfter(moved.Add(time.Second)) {
		if time.Now().After(deadline) {
			t.Fatalf("no flow within %v after the client's public address changed; client moves%s, server moves%s", 4*time.Minute, moves(cliChild.movesAfter(moved, srv), moved), moves(srvChild.movesAfter(moved, cli), moved))
		}
		time.Sleep(200 * time.Millisecond)
	}
	ss := cliChild.between(moved, time.Now())
	back := ss[0].at.Sub(moved)
	t.Logf("flow back %.1fs after the client's public address changed, relayed %v; client moves%s, server moves%s", back.Seconds(), ss[0].relayed, moves(cliChild.movesAfter(moved, srv), moved), moves(srvChild.movesAfter(moved, cli), moved))
	if back > limit {
		t.Fatalf("flow back %.1fs after the client's public address changed, want at most %v", back.Seconds(), limit)
	}
}

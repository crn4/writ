//go:build nat && linux

package run

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func silence(t *testing.T, c interface{ Reflect(int) string }, routers []string, on bool) {
	t.Helper()
	op := "-D"
	if on {
		op = "-I"
	}
	for _, r := range routers {
		for i := range 4 {
			ap := netip.MustParseAddrPort(strings.TrimPrefix(c.Reflect(i), "udp://"))
			args := in(r, "iptables", op, "FORWARD", "-p", "udp", "-d", ap.Addr().String(), "--dport", strconv.Itoa(int(ap.Port())), "-j", "DROP")
			if on {
				sh(t, args...)
			} else {
				exec.Command(args[0], args[1:]...).Run()
			}
		}
	}
}

func drops(t *testing.T, router string) int {
	t.Helper()
	args := in(router, "iptables", "-L", "FORWARD", "-v", "-x", "-n")
	out, err := exec.Command(args[0], args[1:]...).Output()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) > 2 && f[2] == "DROP" && strings.Contains(line, "udp dpt:") {
			if v, err := strconv.Atoi(f[0]); err == nil {
				n += v
			}
		}
	}
	return n
}

func TestNATReflectorSilentForARound(t *testing.T) {
	st := natStand(t)
	const (
		steady  = 10 * time.Second
		window  = 2500 * time.Millisecond
		watch   = 30 * time.Second
		noBreak = 2 * time.Second
		rounds  = 4
		tries   = 8
	)
	for i, tc := range []struct{ cli, srv nat }{{fullCone, fullCone}, {portRestricted, portRestricted}} {
		t.Run(tc.cli.String()+"-"+tc.srv.String(), func(t *testing.T) {
			a, b := newSite(t, fmt.Sprintf("q%d", i), 2*i+21, tc.cli, false), newSite(t, fmt.Sprintf("p%d", i), 2*i+22, tc.srv, false)
			cli, srv := natNode(t, st.c, st.gen, st.via), natNode(t, st.c, st.gen, st.via)
			srvChild := spawn(t, srv, "h"+b.name, "")
			cliChild := spawn(t, cli, "h"+a.name, srv.addr.String())
			within(t, 60*time.Second, "fresh", func() bool { return status(t, cli).Fresh && status(t, srv).Fresh })
			st.enroll(srv, fmt.Sprintf("qsrv%d", i), "srv")
			st.enroll(cli, fmt.Sprintf("qcli%d", i), "cli")
			start := time.Now()
			within(t, 60*time.Second, "direct flow", func() bool {
				s, ok := cliChild.latest()
				return ok && s.at.After(start) && !s.relayed
			})
			first, _ := cliChild.latest()
			routers := []string{"r" + a.name, "r" + b.name}
			t.Cleanup(func() { silence(t, &st.c.TN, routers, false) })
			hits := 0
			prev, last, watched := first.at, first.at, time.Time{}
			for try := 1; hits < rounds; try++ {
				if try > tries {
					t.Fatalf("the reflectors fell silent for both sides in %d of %d tries, want %d", hits, tries, rounds)
				}
				time.Sleep(steady)
				from := time.Now()
				if watched.IsZero() {
					watched = from
				}
				silence(t, &st.c.TN, routers, true)
				time.Sleep(window)
				dropped := [2]int{drops(t, routers[0]), drops(t, routers[1])}
				silence(t, &st.c.TN, routers, false)
				time.Sleep(watch)
				to := time.Now()
				cm, sm := cliChild.movesAfter(watched, srv), srvChild.movesAfter(watched, cli)
				var worst time.Duration
				at := last
				relayed := false
				for _, x := range cliChild.between(prev, to) {
					if !x.at.After(last) {
						continue
					}
					if d := x.at.Sub(last); d > worst {
						worst, at = d, last
					}
					last = x.at
					relayed = relayed || x.relayed
				}
				if d := to.Sub(last); d > worst {
					worst, at = d, last
				}
				t.Logf("try %d: probes dropped %d and %d, longest break %v at %.1fs after the silence, client moves%s, server moves%s, flow:%s", try, dropped[0], dropped[1], worst.Round(100*time.Millisecond), at.Sub(from).Seconds(), moves(cm, watched), moves(sm, watched), cliChild.timeline(from))
				if len(cm) > 0 || len(sm) > 0 {
					t.Fatalf("an endpoint moved around a silent reflector round: client%s, server%s", moves(cm, watched), moves(sm, watched))
				}
				if relayed {
					t.Fatalf("the flow went through a relay around a silent reflector round")
				}
				if worst > noBreak {
					t.Fatalf("the flow broke for %v around a silent reflector round", worst.Round(100*time.Millisecond))
				}
				if dropped[0] >= 4 && dropped[1] >= 4 {
					hits++
				}
				prev = to
			}
		})
	}
}

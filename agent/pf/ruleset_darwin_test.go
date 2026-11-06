package pf

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPfctlParsesTheRulesets(t *testing.T) {
	for name, text := range map[string]string{"guard": guard, "unpinned": unpinned, "exit": exit, "exit without IPv4": exitNoV4,
		"gateway": gateway, "gateway unlinked": gatewayUnlinked, "gateway alone": gatewayAlone} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, pfctl, "-q", "-n", "-f", "-")
		cmd.Stdin = strings.NewReader(text)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Errorf("%s: %v: %s", name, err, out)
		}
	}
}

func TestStatusForwards(t *testing.T) {
	all := Status{Enabled: true, Filter: true, Nat: true, Scrub: true}
	for _, c := range []struct {
		name string
		s    Status
		want bool
	}{
		{"hooked", all, true},
		{"pf off", Status{Filter: true, Nat: true, Scrub: true}, false},
		{"no filter anchor", Status{Enabled: true, Nat: true, Scrub: true}, false},
		{"no nat anchor", Status{Enabled: true, Filter: true, Scrub: true}, false},
		{"no scrub anchor", Status{Enabled: true, Filter: true, Nat: true}, false},
	} {
		if c.s.Forwards() != c.want {
			t.Errorf("%s: %v", c.name, !c.want)
		}
	}
}

func TestStatusGateway(t *testing.T) {
	all := Status{Enabled: true, Filter: true, Nat: true, Scrub: true}
	tagged := "nat on en0 inet all tagged WRIT_FWD -> (en0:0)\npass in quick on utun7 inet from 100.64.0.0/10 to ! <writ-local> no state tag WRIT_FWD\n"
	if !all.Gateway(tagged) || all.Gateway("pass quick on lo0 all no state\n") || (Status{Filter: true, Nat: true, Scrub: true}).Gateway(tagged) {
		t.Fatal("gateway readiness")
	}
}

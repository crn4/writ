package run

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/crn4/writ/agent/dnsd"
)

type resolverParent struct {
	integrated bool
	err        error
	calls      int
}

func (p *resolverParent) Address(netip.Addr) error { return nil }
func (p *resolverParent) DNS() ([]*os.File, error) { return nil, nil }
func (p *resolverParent) Resolver() (bool, error)  { p.calls++; return p.integrated, p.err }

func TestDNSStateIsReadNotAsked(t *testing.T) {
	for _, c := range []struct {
		name       string
		names      bool
		served     int32
		integrated bool
		err        error
		before     string
		after      string
		calls      int
	}{
		{"disabled", false, 0, false, nil, "disabled", "disabled", 0},
		{"not served", true, 0, true, nil, "not served", "not served", 0},
		{"integrated", true, 1, true, nil, "served, integration unknown", "integrated", 1},
		{"not integrated", true, 1, false, nil, "served, integration unknown", "not integrated", 1},
		{"the parent does not answer", true, 1, true, errors.New("timeout"), "served, integration unknown", "served, integration unknown", 1},
	} {
		parent := &resolverParent{integrated: c.integrated, err: c.err}
		a := &Agent{plane: plane{parent: parent}}
		if c.names {
			a.names = &dnsd.Server{}
		}
		a.served.Store(c.served)
		for range 3 {
			if got := a.dnsState(); got != c.before {
				t.Fatalf("%s: before the check %q, want %q", c.name, got, c.before)
			}
		}
		a.checkDNS()
		for range 3 {
			if got := a.dnsState(); got != c.after {
				t.Fatalf("%s: after the check %q, want %q", c.name, got, c.after)
			}
		}
		if parent.calls != c.calls {
			t.Fatalf("%s: the parent was asked %d times, want %d", c.name, parent.calls, c.calls)
		}
	}
}

package run

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
)

func TestAllowed(t *testing.T) {
	a := &Agent{cfg: config.Config{Control: config.Control{Allow: []uint32{1234}}}}
	own := uint32(os.Getuid())
	other := own + 4321
	for _, c := range []struct {
		uid  uint32
		want bool
	}{{0, true}, {own, true}, {1234, true}, {other, other == 1234}} {
		if got := a.allowed(c.uid); got != c.want {
			t.Fatalf("uid %d: got %v", c.uid, got)
		}
	}
}

type applier struct{ applied int }

func (a *applier) Apply(*dataplane.Config, filter.Policy) error { a.applied++; return nil }
func (a *applier) Stale()                                       {}

func TestAddressed(t *testing.T) {
	var asked []netip.Addr
	tn := &applier{}
	a := &addressed{Installer: tn, assign: func(x netip.Addr) error {
		asked = append(asked, x)
		return nil
	}}
	c := &dataplane.Config{IPv6: [16]byte{0xfd, 15: 1}}
	for range 2 {
		if _, err := a.Apply(daemon.Plan{Config: c}); err != nil {
			t.Fatal(err)
		}
	}
	c.HasIPv4, c.IPv4 = true, [4]byte{100, 64, 0, 1}
	if _, err := a.Apply(daemon.Plan{Config: c}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != netip.AddrFrom16(c.IPv6) || asked[1] != netip.AddrFrom4(c.IPv4) || tn.applied != 3 {
		t.Fatalf("asked %v, applied %d", asked, tn.applied)
	}
	b := &addressed{Installer: tn, assign: func(netip.Addr) error { return errors.New("refused") }}
	if _, err := b.Apply(daemon.Plan{Config: &dataplane.Config{IPv6: c.IPv6}}); err == nil || tn.applied != 3 {
		t.Fatal("a plan installed without its addresses")
	}
}

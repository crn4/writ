package run

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/agent/netcfg"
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

type applier struct {
	applied, stale int
	fail           error
}

func (a *applier) Apply(*dataplane.Config, filter.Policy) error {
	if a.fail != nil {
		return a.fail
	}
	a.applied++
	return nil
}
func (a *applier) Stale() { a.stale++ }

func TestAddressed(t *testing.T) {
	var asked []netip.Addr
	var names []*dns.Table
	listened := 0
	tn := &applier{}
	a := &addressed{Installer: tn, assign: func(x netip.Addr) error {
		asked = append(asked, x)
		return nil
	}, listen: func() { listened++ }, names: func(t *dns.Table) { names = append(names, t) }}
	c := &dataplane.Config{IPv6: [16]byte{0xfd, 15: 1}}
	table := new(dns.Table)
	for range 2 {
		if _, err := a.Apply(daemon.Plan{Config: c, Names: table}); err != nil {
			t.Fatal(err)
		}
	}
	if listened != 1 {
		t.Fatalf("DNS asked for %d times for one address", listened)
	}
	c.HasIPv4, c.IPv4 = true, [4]byte{100, 64, 0, 1}
	if _, err := a.Apply(daemon.Plan{Config: c, Names: table}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != netip.AddrFrom16(c.IPv6) || asked[1] != netip.AddrFrom4(c.IPv4) || tn.applied != 3 || listened != 2 {
		t.Fatalf("asked %v, applied %d, DNS asked for %d times", asked, tn.applied, listened)
	}
	a.Stale()
	if len(names) != 4 || names[2] != table || names[3] != nil || tn.stale != 1 {
		t.Fatalf("names %v, stale %d", names, tn.stale)
	}
	tn.fail = errors.New("install failed")
	if _, err := a.Apply(daemon.Plan{Config: c, Names: table}); err == nil || len(names) != 4 {
		t.Fatal("names served for a plan that was not installed")
	}
	tn.fail = nil
	b := &addressed{Installer: tn, assign: func(netip.Addr) error { return errors.New("refused") }}
	if _, err := b.Apply(daemon.Plan{Config: &dataplane.Config{IPv6: c.IPv6}}); err == nil || tn.applied != 3 {
		t.Fatal("a plan installed without its addresses")
	}
}

func TestServeDNSChecksSockets(t *testing.T) {
	names, err := dnsd.New(dnsd.Config{Zone: dns.Zone([]byte("writ")), Clients: 1, Idle: time.Second, Pause: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer names.Close()
	a := &Agent{names: names}
	u, tc, err := netcfg.Listen(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.serveDNS(tc, u); err == nil {
		t.Fatal("a TCP listener taken as UDP")
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(fds[1])
	u, tc, err = netcfg.Listen(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
	if err := a.serveDNS(os.NewFile(uintptr(fds[0]), "unix"), tc); !errors.Is(err, errDNSSocket) {
		t.Fatalf("a unix socket taken as UDP: %v", err)
	}
	u, tc, err = netcfg.Listen(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.serveDNS(u, tc); err != nil {
		t.Fatal(err)
	}
}

type forwardRecorder struct {
	set      []*filter.Forward
	prepared int
}

func (r *forwardRecorder) SetForward(fw *filter.Forward) { r.set = append(r.set, fw) }

func (r *forwardRecorder) PrepareForward(fw *filter.Forward) {
	r.prepared++
	r.set = append(r.set, fw)
}

func TestGatewayInstallsForwarding(t *testing.T) {
	rec := &forwardRecorder{}
	var skipped string
	fail := false
	g := &gateway{tun: rec, log: slog.New(slog.DiscardHandler), host: func(skip string) ([]netip.Addr, []op.Prefix, error) {
		skipped = skip
		if fail {
			return nil, nil, errors.New("no interfaces")
		}
		return nil, nil, nil
	}, skip: "writ0"}
	route := op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}
	g.setRoutes([]op.Prefix{route})
	if len(rec.set) != 1 || rec.set[0] == nil || skipped != "writ0" || rec.prepared != 1 {
		t.Fatalf("set %v, skipped %q", rec.set, skipped)
	}
	g.refresh()
	if len(rec.set) != 2 || rec.set[1] == nil || len(g.routes) != 1 || rec.prepared != 1 {
		t.Fatal("a refresh lost the routes")
	}
	fail = true
	g.refresh()
	if len(rec.set) != 3 || rec.set[2] != nil {
		t.Fatal("unreadable interfaces left forwarding on")
	}
	fail = false
	g.setRoutes([]op.Prefix{{Size: 4, Bits: 40}})
	if len(rec.set) != 4 || rec.set[3] != nil {
		t.Fatal("an invalid route left forwarding on")
	}
}

func TestHostNets(t *testing.T) {
	locals, connected, err := hostNets("")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(locals, netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("loopback missing from %v", locals)
	}
	if !slices.ContainsFunc(connected, func(p op.Prefix) bool { return p.Size == 4 && p.Addr[0] == 127 && p.Bits == 8 }) {
		t.Fatalf("127/8 missing from %v", connected)
	}
}

func TestAddressedRoutes(t *testing.T) {
	var got [][]op.Prefix
	a := &addressed{Installer: &applier{}, routes: func(r []op.Prefix) { got = append(got, r) }}
	r := []op.Prefix{{Size: 4, Bits: 0}}
	if _, err := a.Apply(daemon.Plan{Config: &dataplane.Config{}, Routes: r}); err != nil || len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("routes %v %v", got, err)
	}
}

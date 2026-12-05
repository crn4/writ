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
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/nodeplan"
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
	var forwards []*dnsd.Upstream
	listened, refused := 0, 0
	tn := &applier{}
	a := &addressed{Installer: tn, assign: func(x netip.Addr) error {
		asked = append(asked, x)
		return nil
	}, listen: func() { listened++ }, names: func(t *dns.Table) { names = append(names, t) }, refused: func() { refused++ },
		forward: func(u *dnsd.Upstream) { forwards = append(forwards, u) }}
	c := &dataplane.Config{IPv6: [16]byte{0xfd, 15: 1}}
	table := new(dns.Table)
	for range 2 {
		if _, err := a.Apply(nodeplan.Plan{Config: c, Names: table}); err != nil {
			t.Fatal(err)
		}
	}
	if listened != 1 {
		t.Fatalf("DNS asked for %d times for one address", listened)
	}
	c.HasIPv4, c.IPv4 = true, [4]byte{100, 64, 0, 1}
	if _, err := a.Apply(nodeplan.Plan{Config: c, Names: table}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != netip.AddrFrom16(c.IPv6) || asked[1] != netip.AddrFrom4(c.IPv4) || tn.applied != 3 || listened != 2 || refused != 3 {
		t.Fatalf("asked %v, applied %d, DNS asked for %d times", asked, tn.applied, listened)
	}
	a.Stale()
	if len(names) != 4 || names[2] != table || names[3] != nil || tn.stale != 1 || len(forwards) != 1 || forwards[0] != nil {
		t.Fatalf("names %v, forwards %v, stale %d", names, forwards, tn.stale)
	}
	tn.fail = errors.New("install failed")
	if _, err := a.Apply(nodeplan.Plan{Config: c, Names: table}); err == nil || len(names) != 4 || refused != 3 {
		t.Fatal("names served or members dropped for a plan that was not installed")
	}
	tn.fail = nil
	b := &addressed{Installer: tn, assign: func(netip.Addr) error { return errors.New("refused") }}
	if _, err := b.Apply(nodeplan.Plan{Config: &dataplane.Config{IPv6: c.IPv6}}); err == nil || tn.applied != 3 {
		t.Fatal("a plan installed without its addresses")
	}
}

func TestServeDNSChecksSockets(t *testing.T) {
	names, err := dnsd.New(dnsd.Config{Zone: dns.Zone([]byte("writ")), Clients: 1, Idle: time.Second, Pause: time.Millisecond, Inflight: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer names.Close()
	a := &Agent{plane: plane{names: names}}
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

type socketParent struct{ resolverParent }

func (p *socketParent) DNS() ([]*os.File, error) {
	u, t, err := netcfg.Listen(netip.MustParseAddr("127.0.0.1"), 0)
	return []*os.File{u, t}, err
}

func TestListenChecksIntegration(t *testing.T) {
	names, err := dnsd.New(dnsd.Config{Zone: dns.Zone([]byte("writ")), Clients: 1, Idle: time.Second, Pause: time.Millisecond, Inflight: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer names.Close()
	parent := &socketParent{resolverParent{integrated: true}}
	a := &Agent{plane: plane{names: names, parent: parent, log: slog.New(slog.DiscardHandler)}}
	a.listenAndCheck()
	if got := a.dnsState(); got != "integrated" || parent.calls != 1 || a.served.Load() != 1 {
		t.Fatalf("after the DNS sockets: %q, asked %d times, served %d", got, parent.calls, a.served.Load())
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

func TestGatewayIPv4OnlyOnMac(t *testing.T) {
	v4 := op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}
	v6 := op.Prefix{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}, Size: 16, Bits: 32}
	for _, c := range []struct {
		name   string
		v4only bool
		want   []op.Prefix
	}{{"Linux", false, []op.Prefix{v4, v6}}, {"macOS", true, []op.Prefix{v4}}} {
		g := &gateway{tun: &forwardRecorder{}, log: slog.New(slog.DiscardHandler), v4only: c.v4only,
			host: func(string) ([]netip.Addr, []op.Prefix, error) { return nil, nil, nil }}
		g.setRoutes([]op.Prefix{v4, v6})
		if !slices.Equal(g.routes, c.want) {
			t.Errorf("%s: %v", c.name, g.routes)
		}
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
	if _, err := a.Apply(nodeplan.Plan{Config: &dataplane.Config{}, Routes: r}); err != nil || len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("routes %v %v", got, err)
	}
}

func TestAddressedPeers(t *testing.T) {
	ap := &applier{}
	w := newPeerWatch()
	a := &addressed{Installer: ap, peers: w}
	plan := func(keys ...byte) nodeplan.Plan {
		return nodeplan.Plan{Config: &dataplane.Config{Peers: peersOf(keys...)}}
	}
	woke := func() bool {
		select {
		case <-w.wake:
			return true
		default:
			return false
		}
	}
	steps := []struct {
		name  string
		do    func() error
		woken bool
	}{
		{"a plan with a peer", func() error { _, err := a.Apply(plan(1)); return err }, true},
		{"the same plan", func() error { _, err := a.Apply(plan(1)); return err }, false},
		{"stale", func() error { a.Stale(); return nil }, false},
		{"the same peer after stale", func() error { _, err := a.Apply(plan(1)); return err }, true},
		{"a failed install with a new peer", func() error {
			ap.fail = errors.New("refused")
			defer func() { ap.fail = nil }()
			if _, err := a.Apply(plan(1, 2)); err == nil {
				return errors.New("the install did not fail")
			}
			return nil
		}, false},
		{"the new peer installed", func() error { _, err := a.Apply(plan(1, 2)); return err }, true},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if got := woke(); got != s.woken {
			t.Fatalf("%s: woke %v", s.name, got)
		}
	}
}

func TestExitUpstream(t *testing.T) {
	cfg := config.Default()
	cfg.Exit.Resolvers = []string{"8.8.8.8", "2001:4860::8888"}
	p := &dataplane.Config{IPv6: [16]byte{0xfd, 1, 2, 3, 4, 5, 15: 9}, HasIPv4: true, IPv4: [4]byte{100, 64, 0, 9}, Network: params.ULA{0xfd, 1, 2, 3, 4, 5}}
	exit := []dataplane.Choice{{Gateway: op.KeyID{1}, Prefix: op.Prefix{Size: 4}}, {Gateway: op.KeyID{1}, Prefix: op.Prefix{Size: 16}}}
	in := []dataplane.ChoiceState{dataplane.ChoiceInForce, dataplane.ChoiceInForce}
	up := exitUpstream(&cfg, p, exit, in)
	if up == nil || len(up.Resolvers) != 2 || up.V4 != netip.MustParseAddr("100.64.0.9") || up.V6 != netip.MustParseAddr("fd01:203:405::9") || up.Port != 53 {
		t.Fatalf("upstream %+v", up)
	}
	if len(up.Network) != 2 || !up.Network[1].Contains(netip.MustParseAddr("fd01:203:405::7")) || !up.Network[0].Contains(netip.MustParseAddr("100.100.0.1")) {
		t.Fatalf("network ranges %v", up.Network)
	}
	if exitUpstream(&cfg, p, exit, []dataplane.ChoiceState{dataplane.ChoiceNoAllow, dataplane.ChoiceInForce}) != nil ||
		exitUpstream(&cfg, p, exit, []dataplane.ChoiceState{dataplane.ChoiceInForce, dataplane.ChoiceNoRoute}) != nil {
		t.Fatal("forwarding while the exit is not in force")
	}
	if exitUpstream(&cfg, p, exit[:1], in[:1]) != nil {
		t.Fatal("forwarding without an exit")
	}
	p.HasIPv4 = false
	if up := exitUpstream(&cfg, p, exit, in); up.V4.IsValid() {
		t.Fatal("an IPv4 source without a pinned IPv4 address")
	}
	cfg.Exit.Resolvers = nil
	if exitUpstream(&cfg, p, exit, in) != nil {
		t.Fatal("forwarding without resolvers")
	}
}

func TestForwardingFollowsFreshness(t *testing.T) {
	cfg := config.Default()
	cfg.DNS.Enabled = true
	g := genesis.Genesis{Params: params.Default()}
	p := &plane{}
	tn := &applier{}
	inst := &addressed{Installer: tn}
	if err := p.openNames(&cfg, &g, inst); err != nil {
		t.Fatal(err)
	}
	defer p.names.Close()
	up := &dnsd.Upstream{Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Port: 53}
	inst.chosen = func(*dataplane.Config, []dataplane.Choice, []dataplane.ChoiceState) { p.names.SetUpstream(up) }
	plan := nodeplan.Plan{Config: &dataplane.Config{IPv6: [16]byte{0xfd, 15: 1}}, Names: new(dns.Table)}
	if _, err := inst.Apply(plan); err != nil || !p.names.Forwarding() {
		t.Fatalf("a fresh plan with an exit: forwarding %v, %v", p.names.Forwarding(), err)
	}
	inst.Stale()
	if p.names.Forwarding() {
		t.Fatal("a stale node still forwards DNS")
	}
	if _, err := inst.Apply(plan); err != nil || !p.names.Forwarding() {
		t.Fatalf("fresh again: forwarding %v, %v", p.names.Forwarding(), err)
	}
}

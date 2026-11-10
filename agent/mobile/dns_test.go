package mobile

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type zone map[string]netip.Addr

type udpConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, a net.Addr) (int, error)
}

func serveDNS(c udpConn, names zone, silent *atomic.Bool, asked *atomic.Int64) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		asked.Add(1)
		if silent != nil && silent.Load() {
			continue
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true})
		b.StartQuestions()
		b.Question(q)
		a, ok := names[strings.TrimSuffix(q.Name.String(), ".")]
		if !ok {
			b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError})
			b.StartQuestions()
			b.Question(q)
		} else if q.Type == dnsmessage.TypeA && a.Is4() {
			b.StartAnswers()
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a.As4()})
		}
		out, err := b.Finish()
		if err == nil {
			c.WriteTo(out, from)
		}
	}
}

type answer struct {
	rcode dnsmessage.RCode
	addr  netip.Addr
}

func (p *phone) lookup(to netip.Addr, name string, typ dnsmessage.Type, wait time.Duration) (answer, bool) {
	c, err := p.net.DialUDPAddrPort(netip.AddrPortFrom(p.addr, 0), netip.AddrPortFrom(to, 53))
	if err != nil {
		return answer{}, false
	}
	defer c.Close()
	id := uint16(time.Now().UnixNano())
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(q); err != nil {
		return answer{}, false
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return answer{}, false
	}
	var m dnsmessage.Message
	if m.Unpack(buf[:n]) != nil || m.ID != id || len(m.Questions) != 1 || m.Questions[0].Name.String() != name+"." {
		return answer{}, false
	}
	out := answer{rcode: m.RCode}
	for _, r := range m.Answers {
		switch v := r.Body.(type) {
		case *dnsmessage.AResource:
			out.addr = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			out.addr = netip.AddrFrom16(v.AAAA)
		}
	}
	return out, true
}

func TestPhoneDNSThroughGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	me := &author{t: t, c: c, key: anchortest.Key(t, "me"), era: op.EraRef{Counter: 1}}
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&me.key), Label: []byte("me"),
		Caps:      must(op.NewCaps(op.Cap{Action: op.ActEnrollOwn, Area: must(op.NewArea(op.AreaItem{Path: path("me"), Subtree: true}))}, op.Cap{Action: op.ActRouteOwn})),
		NodeLimit: 4, DeviceLimit: 4, FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &me.key))
	gen := writeGenesis(t, &c.G)

	mac := must(keys.Generate(rand.Reader))
	rawPhone := newKeys(t)
	ph := must(keys.Parse(rawPhone))
	owner := op.Owner{Personal: true, Subject: anchortest.Pub(&me.key).ID()}
	macRef, _ := me.issue(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: mac.NodePublic(), WireGuard: mac.WireGuardPublic(), Owner: owner, Name: []byte("mac"), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}
	}, &mac.Node)
	me.issue(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: ph.NodePublic(), WireGuard: ph.WireGuardPublic(), Owner: owner, Name: []byte("phone"), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 3}}
	}, &ph.Node)
	pfx := func(s string) op.Prefix { return must(routes.ParsePrefix(s)) }
	corpDNS := op.Address{Addr: [16]byte{198, 51, 100, 7}, Size: 4}
	outsideDNS := op.Address{Addr: [16]byte{198, 51, 100, 200}, Size: 4}
	me.issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: macRef, Prefixes: must(op.NewPrefixes(pfx("198.51.100.0/24"))),
			DNS: must(op.NewAddresses(corpDNS, outsideDNS))}}
	})
	self := op.Tag{Kind: op.UserTag, Subject: owner.Subject}
	_, allowedAt := me.issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: self, Destination: self,
			Ports:    must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 3000, High: 3000}, op.PortRange{Proto: op.ProtoUDP, Low: 53, High: 53})),
			Prefixes: must(op.NewPrefixes(pfx("198.51.100.0/25")))}}
	})

	r := startRelay(t, c, gen)
	at := r.Addr().(*net.UDPAddr).AddrPort()
	macV6 := netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, mac.NodePublic().Bytes))
	macV4 := netip.AddrFrom4([4]byte{100, 64, 0, 2})
	gw, gnet := startGatewayNet(t, c, gen, mac, at, []netip.Addr{macV6, macV4, target, outside, noRoute})
	var silent atomic.Bool
	var corpAsked, publicAsked atomic.Int64
	corp, err := gnet.ListenUDPAddrPort(netip.AddrPortFrom(target, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { corp.Close() })
	go serveDNS(corp, zone{"corp.example": netip.MustParseAddr("10.20.30.40"), "rebind.example": netip.MustParseAddr("100.64.0.3")}, &silent, &corpAsked)
	public, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { public.Close() })
	go serveDNS(public, zone{"public.example": netip.MustParseAddr("192.0.2.80"), "nodata.example": netip.MustParseAddr("2001:db8::80")}, nil, &publicAsked)
	within(t, 60*time.Second, "the relay up", r.Up)
	within(t, 60*time.Second, "the gateway with the phone as its peer", func() bool { st := gw.Status(); return st.Fresh && st.Peers == 1 })

	srv := must(keys.Generate(rand.Reader))
	b := makeBundle(t, &c.G, c.URL(0), []genesis.Key{c.G.Anchors[0].Freshness}, 2, [32]byte(c.BlockHash(0, 2)), srv.NodePublic(),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freePort(t)), "server.t1.writ.internal")
	b = withRelay(t, b, at)
	dir := t.TempDir()
	settings := strings.TrimSuffix(gatewaySettings, "}") + `, "dns_gateway_wait": "700ms", "dns_fallback": ["` + public.LocalAddr().String() + `"]}`
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &phone{t: t, addr: address(t, b, rawPhone)}
	phoneV4 := netip.AddrFrom4([4]byte{100, 64, 0, 3})
	var tn *netstack.Net
	core, err := start(dir, b, rawPhone, func(mtu int) (tun.Device, error) {
		td, n, err := netstack.CreateNetTUN([]netip.Addr{p.addr, phoneV4}, nil, mtu)
		tn = n
		return td, err
	}, conn.NewStdNetBind(), system{})
	if err != nil {
		t.Fatal(err)
	}
	p.core, p.net = core, tn
	t.Cleanup(core.Stop)
	defer func() {
		if t.Failed() {
			t.Logf("gateway %+v; phone %+v; corp asked %d, public asked %d", gw.Status(), core.Status(), corpAsked.Load(), publicAsked.Load())
		}
	}()
	virtual := VirtualDNS(c.G.Params.NetworkPrefix)
	macID := mac.NodePublic().ID()
	macHex := hex.EncodeToString(macID[:])
	var macName string
	within(t, 30*time.Second, "the phone fresh with the Allow", func() bool {
		st := core.Status()
		if st.Fresh && st.Up && st.Height >= uint64(allowedAt) && len(st.Gateways) == 1 {
			macName = st.Gateways[0].Name
			return true
		}
		return false
	})
	if st := core.Status(); st.DNS != "server" || st.DNSAddress != virtual.String() || len(st.DNSServers) != 0 || st.DNSGateway != nil {
		t.Fatalf("before a choice: %+v", st)
	}
	if a, ok := p.lookup(virtual, "public.example", dnsmessage.TypeA, 3*time.Second); !ok || a.addr.String() != "192.0.2.80" {
		t.Fatalf("a public name without a gateway: %+v %v", a, ok)
	}
	if a, ok := p.lookup(virtual, macName, dnsmessage.TypeAAAA, 3*time.Second); !ok || a.addr != macV6 {
		t.Fatalf("%s: %+v %v", macName, a, ok)
	}
	negatives := func(when string) {
		t.Helper()
		before := publicAsked.Load()
		if a, ok := p.lookup(virtual, "nothing.example", dnsmessage.TypeA, 3*time.Second); !ok || a.rcode != dnsmessage.RCodeNameError {
			t.Fatalf("an unknown public name %s: %+v %v", when, a, ok)
		}
		if a, ok := p.lookup(virtual, "nodata.example", dnsmessage.TypeA, 3*time.Second); !ok || a.rcode != dnsmessage.RCodeSuccess || a.addr.IsValid() {
			t.Fatalf("a public name without the type %s: %+v %v", when, a, ok)
		}
		if publicAsked.Load() < before+2 {
			t.Fatalf("the public DNS not asked %s", when)
		}
	}
	negatives("without a gateway")
	if corpAsked.Load() != 0 {
		t.Fatal("the gateway's DNS asked without a choice")
	}
	st := core.Status()
	if st.Version == "" || st.LastRound == 0 || !st.RoundOK || st.FreshLeft <= 0 {
		t.Fatalf("version and round: %q %d %v %d", st.Version, st.LastRound, st.RoundOK, st.FreshLeft)
	}
	device := func(state string) func(statusd.Peer) bool {
		return func(d statusd.Peer) bool { return d.Name == macName && d.IPv6 == macV6.String() && d.State == state }
	}
	if len(st.Devices) != st.Peers || !slices.ContainsFunc(st.Devices, device(statusd.Never)) {
		t.Fatalf("the gateway among the devices, without a handshake before any traffic to it: %+v", st.Devices)
	}

	before := core.WaitChange(^uint64(0), 0)
	woke := make(chan uint64, 1)
	go func() { woke <- core.WaitChange(before, 15*time.Second) }()
	p.choose(t, dir, macHex)
	deadline := time.Now().Add(15 * time.Second)
	for g := <-woke; ; g = core.WaitChange(g, time.Until(deadline)) {
		if g == before || time.Now().After(deadline) {
			t.Fatal("choosing a gateway did not wake a waiter for a change that shows the gateway's DNS")
		}
		if st := core.Status(); st.Up && st.DNS == "gateway" && len(st.DNSServers) == 1 && st.DNSServers[0] == "198.51.100.7" {
			break
		}
	}
	took := within(t, 15*time.Second, "a name through the gateway's DNS", func() bool {
		a, ok := p.lookup(virtual, "corp.example", dnsmessage.TypeA, 2*time.Second)
		return ok && a.addr.String() == "10.20.30.40"
	})
	if st := core.Status(); !slices.ContainsFunc(st.Devices, device(statusd.Online)) {
		t.Fatalf("the gateway online after a name through it: %+v", st.Devices)
	}
	t.Logf("a name resolved through the gateway's DNS %v after its servers were chosen", took)
	if g := core.Status().DNSGateway; g == nil || g.Answered == 0 || g.Asked < g.Answered || g.LastMS < 0 || g.LastMS > 1000 {
		t.Fatalf("the gateway's DNS counted: %+v", g)
	}
	asked := publicAsked.Load()
	if a, ok := p.lookup(virtual, "nothing.example", dnsmessage.TypeA, 3*time.Second); !ok || a.rcode != dnsmessage.RCodeNameError || publicAsked.Load() != asked {
		t.Fatalf("an unknown name through the gateway: %+v %v", a, ok)
	}
	if a, ok := p.lookup(virtual, "rebind.example", dnsmessage.TypeA, 3*time.Second); !ok || a.rcode != dnsmessage.RCodeServerFailure || a.addr.IsValid() {
		t.Fatalf("an answer into the network's addresses: %+v %v", a, ok)
	}
	if a, ok := p.lookup(virtual, macName, dnsmessage.TypeAAAA, 3*time.Second); !ok || a.addr != macV6 {
		t.Fatalf("%s with the gateway's DNS: %+v %v", macName, a, ok)
	}

	silent.Store(true)
	start := time.Now()
	if a, ok := p.lookup(virtual, "public.example", dnsmessage.TypeA, 5*time.Second); !ok || a.addr.String() != "192.0.2.80" {
		t.Fatalf("the fallback while the gateway's DNS is silent: %+v %v", a, ok)
	}
	if d := time.Since(start); d < 600*time.Millisecond || d > 4*time.Second {
		t.Fatalf("the fallback answered after %v", d)
	}
	late := core.Status().DNSGateway.Late
	asked = publicAsked.Load()
	if a, ok := p.lookup(virtual, "corp.example", dnsmessage.TypeA, 5*time.Second); !ok || a.rcode != dnsmessage.RCodeServerFailure || a.addr.IsValid() || publicAsked.Load() == asked {
		t.Fatalf("a gateway's name the public DNS does not know, while the gateway is silent: %+v %v", a, ok)
	}
	if a, ok := p.lookup(virtual, "nodata.example", dnsmessage.TypeA, 5*time.Second); !ok || a.rcode != dnsmessage.RCodeServerFailure {
		t.Fatalf("an empty public answer while the gateway is silent: %+v %v", a, ok)
	}
	if g := core.Status().DNSGateway; g.Late <= late || g.LateAt == 0 {
		t.Fatalf("a silent gateway's DNS not counted: %+v", g)
	}
	corpBefore := corpAsked.Load()
	if a, ok := p.lookup(virtual, macName, dnsmessage.TypeAAAA, time.Second); !ok || a.addr != macV6 || corpAsked.Load() != corpBefore {
		t.Fatalf("%s while the gateway is silent: %+v %v", macName, a, ok)
	}
	silent.Store(false)

	p.choose(t, dir)
	within(t, 5*time.Second, "back to the server's DNS", func() bool { return core.Status().DNS == "server" })
	corpBefore = corpAsked.Load()
	start = time.Now()
	if a, ok := p.lookup(virtual, "public.example", dnsmessage.TypeA, 3*time.Second); !ok || a.addr.String() != "192.0.2.80" || time.Since(start) > 500*time.Millisecond || corpAsked.Load() != corpBefore {
		t.Fatalf("a public name after the choice was removed: %+v %v %v", a, ok, time.Since(start))
	}
	negatives("after the choice was removed")
}

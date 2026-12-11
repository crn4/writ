package mobile

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
)

const gwHex = "0101010101010101010101010101010101010101010101010101010101010101"

func gatewaysJSON(ids ...string) string {
	b, _ := json.Marshal(gatewayFile{Gateways: ids})
	return string(b)
}

func prefixes(ss ...string) []op.Prefix {
	out := make([]op.Prefix, len(ss))
	for i, s := range ss {
		out[i] = must(routes.ParsePrefix(s))
	}
	return out
}

func TestChoiceFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, GatewaysFile)
	other := strings.Repeat("02", 32)
	for _, tc := range []struct {
		name string
		body string
		want []string
		err  error
	}{
		{"no file", "", nil, nil},
		{"no gateways", `{"gateways": []}`, nil, nil},
		{"one gateway", gatewaysJSON(gwHex), []string{gwHex}, nil},
		{"two gateways sorted", gatewaysJSON(other, gwHex), []string{gwHex, other}, nil},
		{"a gateway twice", gatewaysJSON(gwHex, gwHex), []string{gwHex}, nil},
		{"the zero key", gatewaysJSON(strings.Repeat("00", 32)), nil, ErrGateways},
		{"a short gateway", gatewaysJSON("0101"), nil, ErrGateways},
		{"not hex", gatewaysJSON(strings.Repeat("zz", 32)), nil, ErrGateways},
		{"the pair format", `{"routes": [{"gateway": "` + gwHex + `", "prefix": "10.0.0.0/8"}]}`, nil, ErrGateways},
		{"an unknown field", `{"gateways": [], "exit": true}`, nil, ErrGateways},
		{"a second value", `{"gateways": []} {}`, nil, ErrGateways},
		{"more than the limit", gatewaysJSON(gwHex, other, strings.Repeat("03", 32), strings.Repeat("04", 32), strings.Repeat("05", 32)), nil, ErrGateways},
		{"too large", `{"gateways": []}` + strings.Repeat(" ", maxGatewaysFile), nil, ErrGateways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(path)
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			list, err := readChoice(path, 4)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || list != nil {
					t.Fatalf("%v %v, want %v", list, err, tc.err)
				}
				return
			}
			if err != nil || len(list) != len(tc.want) {
				t.Fatalf("%v %v", list, err)
			}
			for i := range list {
				if keyString(list[i]) != tc.want[i] {
					t.Fatalf("%v", list)
				}
			}
		})
	}
}

func TestChoiceReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, GatewaysFile)
	c := newChoices(path, params.ULA{0xfd}, 4, nil, op.KeyID{9})
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	if f := c.file.Load(); f.gateways != nil || f.gen != 0 || c.failure() != "" {
		t.Fatalf("no file: %+v", f)
	}
	write(gatewaysJSON(gwHex))
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	first := c.file.Load()
	if len(first.gateways) != 1 || first.gen != 1 {
		t.Fatalf("one gateway: %+v", first)
	}
	if err := c.load(); err != nil || c.file.Load() != first {
		t.Fatalf("the same file replaced the choice: %v", err)
	}
	write(`{"routes": []}`)
	if err := c.load(); !errors.Is(err, ErrGateways) || c.failure() == "" {
		t.Fatalf("an old route file: %v", err)
	}
	if c.file.Load() != first {
		t.Fatal("a refused file replaced the choice")
	}
	os.Remove(path)
	if err := c.load(); err != nil || c.failure() != "" {
		t.Fatal(err)
	}
	if f := c.file.Load(); f.gateways != nil || f.gen != 2 {
		t.Fatalf("a removed file: %+v", f)
	}
}

func TestWidest(t *testing.T) {
	for _, tc := range []struct {
		in, want []string
	}{
		{nil, nil},
		{[]string{"10.14.0.0/24"}, []string{"10.14.0.0/24"}},
		{[]string{"172.24.0.0/14", "10.14.0.0/24"}, []string{"10.14.0.0/24", "172.24.0.0/14"}},
		{[]string{"10.1.0.0/16", "10.0.5.0/24", "10.0.0.0/8", "10.0.0.0/16"}, []string{"10.0.0.0/8"}},
		{[]string{"10.0.0.7/32", "10.0.0.0/24", "10.0.1.0/24"}, []string{"10.0.0.0/24", "10.0.1.0/24"}},
	} {
		got := widest(prefixes(tc.in...))
		if len(got) != len(tc.want) {
			t.Fatalf("%v: %v", tc.in, got)
		}
		for i := range got {
			if prefixString(got[i]) != tc.want[i] {
				t.Fatalf("%v: %v", tc.in, got)
			}
		}
	}
}

func TestMerge(t *testing.T) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	a, b, c := op.KeyID{1}, op.KeyID{2}, op.KeyID{3}
	type pair struct {
		gw     op.KeyID
		prefix string
	}
	for _, tc := range []struct {
		name  string
		on    []offer
		max   int
		want  []pair
		clash []pair
		err   error
	}{
		{"nothing chosen", nil, 4, nil, nil, nil},
		{"a gateway without Routes", []offer{{a, nil}}, 4, nil, nil, nil},
		{"every prefix of one gateway", []offer{{a, prefixes("10.14.0.0/24", "172.24.0.0/14")}}, 4,
			[]pair{{a, "10.14.0.0/24"}, {a, "172.24.0.0/14"}}, nil, nil},
		{"two disjoint gateways", []offer{{a, prefixes("10.14.0.0/24")}, {b, prefixes("10.15.0.0/24")}}, 4,
			[]pair{{a, "10.14.0.0/24"}, {b, "10.15.0.0/24"}}, nil, nil},
		{"an overlap drops both sides, keeps the rest", []offer{{a, prefixes("10.0.0.0/8", "192.168.1.0/24")}, {b, prefixes("10.14.0.0/24", "172.24.0.0/14")}, {c, prefixes("198.51.100.0/24")}}, 8,
			[]pair{{a, "192.168.1.0/24"}, {b, "172.24.0.0/14"}, {c, "198.51.100.0/24"}}, []pair{{a, "10.0.0.0/8"}, {b, "10.14.0.0/24"}}, nil},
		{"the same prefix through two gateways", []offer{{a, prefixes("10.14.0.0/24")}, {b, prefixes("10.14.0.0/24")}}, 4,
			nil, []pair{{a, "10.14.0.0/24"}, {b, "10.14.0.0/24"}}, nil},
		{"exactly the limit", []offer{{a, prefixes("10.1.0.0/16", "10.2.0.0/16")}, {b, prefixes("10.3.0.0/16", "10.4.0.0/16")}}, 4,
			[]pair{{a, "10.1.0.0/16"}, {a, "10.2.0.0/16"}, {b, "10.3.0.0/16"}, {b, "10.4.0.0/16"}}, nil, nil},
		{"over the limit uses none", []offer{{a, prefixes("10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16")}, {b, prefixes("10.4.0.0/16", "10.5.0.0/16")}}, 4,
			nil, nil, ErrTooMany},
		{"a prefix the core refuses uses none", []offer{{a, prefixes("10.0.0.0/8", "127.0.0.0/8")}}, 4, nil, nil, dataplane.ErrChoice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := merge(ula, tc.on, tc.max)
			same := func(got []dataplane.Choice, want []pair) bool {
				if len(got) != len(want) {
					return false
				}
				for i := range got {
					if got[i].Gateway != want[i].gw || prefixString(got[i].Prefix) != want[i].prefix {
						return false
					}
				}
				return true
			}
			var dropped []dataplane.Choice
			for i := range tc.on {
				for _, p := range tc.on[i].prefixes {
					if _, ok := clash(tc.on, i, &p); ok {
						dropped = append(dropped, dataplane.Choice{Gateway: tc.on[i].gateway, Prefix: p})
					}
				}
			}
			if !same(e.list, tc.want) || !same(dropped, tc.clash) || !errors.Is(e.err, tc.err) || (tc.err == nil) != (e.err == nil) {
				t.Fatalf("list %v clash %v err %v", e.list, dropped, e.err)
			}
			if e.err == nil && dataplane.CheckChoice(ula, e.list, tc.max) != nil {
				t.Fatalf("a merged choice the core refuses: %v", e.list)
			}
		})
	}
}

func TestGatewayStates(t *testing.T) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	a, b, c := op.KeyID{1}, op.KeyID{2}, op.KeyID{3}
	names := []named{{a, "mac.me.user.writ.internal"}, {b, ""}, {c, "pc.me.user.writ.internal"}}
	e := merge(ula, []offer{{a, prefixes("10.0.0.0/8", "192.168.1.0/24")}, {b, prefixes("10.14.0.0/24")}}, 4)
	v := &view{chosen: e.list, states: []dataplane.ChoiceState{dataplane.ChoiceNoAllow}, names: names}
	for _, tc := range []struct {
		gw   int
		p    string
		want string
	}{
		{0, "10.0.0.0/8", "overlaps 10.14.0.0/24 through " + keyString(b)[:16] + "; through neither"},
		{0, "192.168.1.0/24", "no Allow to the prefix"},
		{1, "10.14.0.0/24", "overlaps 10.0.0.0/8 through mac.me.user.writ.internal; through neither"},
	} {
		p := must(routes.ParsePrefix(tc.p))
		if got := v.chosenState(nil, e, tc.gw, &p, 4); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.p, got, tc.want)
		}
	}
	over := merge(ula, []offer{{a, prefixes("10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16")}}, 2)
	p := must(routes.ParsePrefix("10.1.0.0/16"))
	if got := (&view{names: names}).chosenState(nil, over, 0, &p, 2); got != "not used: more than 2 prefixes in all" {
		t.Errorf("over the limit: %q", got)
	}
	for _, tc := range []struct {
		name string
		ps   []string
		max  int
		want string
	}{
		{"disjoint", []string{"172.24.0.0/14"}, 8, ""},
		{"inside a chosen prefix", []string{"172.24.0.0/14", "10.200.0.0/16"}, 8, "10.200.0.0/16 overlaps 10.0.0.0/8 through mac.me.user.writ.internal"},
		{"around a chosen prefix", []string{"192.168.0.0/16"}, 8, "192.168.0.0/16 overlaps 192.168.1.0/24 through mac.me.user.writ.internal"},
		{"over the limit", []string{"172.24.0.0/14", "172.16.0.0/14"}, 4, "more than 4 prefixes in all"},
	} {
		if got := v.blocked(nil, e, prefixes(tc.ps...), tc.max); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestStatusRoutes(t *testing.T) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	a, b := op.KeyID{1}, op.KeyID{2}
	e := merge(ula, []offer{{a, prefixes("10.14.0.0/24", "10.15.0.0/24")}}, 4)
	var v *view
	got, gws := v.status(e, []op.KeyID{a, b})
	if len(got) != 2 || got[0].State != pending || got[0].Prefix != "10.14.0.0/24" || got[0].Gateway != keyString(a) ||
		len(gws) != 2 || !gws[0].On || len(gws[0].Prefixes) != 2 || gws[0].Prefixes[1].State != pending || !gws[1].On || len(gws[1].Prefixes) != 0 {
		t.Fatalf("before a plan: %+v %+v", got, gws)
	}
	v = &view{chosen: e.list[:1], states: []dataplane.ChoiceState{dataplane.ChoiceNoAllow}, names: []named{{a, "mac.me.user.writ.internal"}},
		gateways: []Gateway{{Gateway: keyString(a), On: true}, {Gateway: keyString(b), Blocked: "x"}}}
	got, gws = v.status(e, []op.KeyID{b})
	if got[0].State != "no Allow to the prefix" || got[0].Name != "mac.me.user.writ.internal" || got[1].State != pending ||
		len(gws) != 2 || gws[0].On || !gws[1].On || !v.gateways[0].On || v.gateways[1].On {
		t.Fatalf("after the file changed: %+v %+v", got, gws)
	}
	c := op.KeyID{3}
	if _, gws = v.status(&expansion{}, []op.KeyID{c}); len(gws) != 3 || gws[2].Gateway != keyString(c) || !gws[2].On {
		t.Fatalf("a chosen gateway the plan has not seen: %+v", gws)
	}
}

func TestGatewaysThroughTheRelay(t *testing.T) {
	via := netip.MustParseAddrPort("192.0.2.9:26662")
	route := []op.Prefix{must(routes.ParsePrefix("10.14.0.0/24"))}
	peers := []dataplane.Peer{
		{Node: 1, WireGuard: [32]byte{1}},
		{Node: 2, WireGuard: [32]byte{2}, Routes: route},
		{Node: 3, WireGuard: [32]byte{3}, Routes: route},
	}
	id := func(f state.FID) op.KeyID { return op.KeyID{byte(f)} }
	server := [32]byte{3}
	got := withTargets(routedPeers(peers, id, &server), via)
	k := op.KeyID{2}
	if len(got) != 1 || got[0].wg != [32]byte{2} || got[0].node != k || got[0].target != relay.Target(via, &k) {
		t.Fatalf("gateways %+v", got)
	}
	if got := withTargets(routedPeers(peers, id, &server), netip.AddrPort{}); got != nil {
		t.Fatalf("gateways without a relay: %+v", got)
	}
	e := &endpoints{}
	e.at.Store(&serverAt{at: "192.0.2.1:51820"})
	e.key.Store(&server)
	gws := withTargets(routedPeers(peers, id, nil), via)
	e.gateways.Store(&gws)
	for _, tc := range []struct {
		key  [32]byte
		want string
	}{
		{[32]byte{1}, ""},
		{[32]byte{2}, gws[0].target},
		{[32]byte{3}, "192.0.2.1:51820"},
	} {
		if at, ok := e.Endpoint(&tc.key); ok != (tc.want != "") || at != tc.want {
			t.Fatalf("peer %x: %q %v", tc.key[0], at, ok)
		}
	}
	e.gateways.Store(nil)
	if _, ok := e.Endpoint(&[32]byte{2}); ok || len(e.relayed()) != 0 {
		t.Fatal("a gateway endpoint after the core went stale")
	}
}

func withRelay(t *testing.T, raw []byte, via netip.AddrPort) []byte {
	t.Helper()
	var b bundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	for i := range b.Anchors {
		b.Anchors[i].Relay = via.String()
	}
	out, err := bundle.Marshal(&b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStartStopWithRoutes(t *testing.T) {
	quiet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	var heard atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := quiet.ReadFromUDP(buf); err != nil {
				return
			}
			heard.Add(1)
		}
	}()
	at := quiet.LocalAddr().(*net.UDPAddr).AddrPort()
	b, k := withRelay(t, offline(t, 5), at), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON(gwHex)), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(b, k)
	if err != nil || info.Relay != at.String() {
		t.Fatalf("inspect %+v %v", info, err)
	}
	before := runtime.NumGoroutine()
	addr := address(t, b, k)
	for range 2 {
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
		time.Sleep(200 * time.Millisecond)
		st := c.Status()
		if !st.Running || st.Relay != at.String() || st.Registered || st.IPv4 != "" || len(st.Routes) != 0 || len(st.Gateways) != 1 || !st.Gateways[0].On || st.RoutesError != "" {
			t.Fatalf("status %+v", st)
		}
		if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON("0101")), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload(); err == nil || c.Status().RoutesError == "" || len(c.Status().Gateways) != 1 {
			t.Fatalf("a refused reload: %v %+v", err, c.Status())
		}
		if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON(gwHex)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload(); err != nil {
			t.Fatal(err)
		}
		c.Wake()
		c.PathChanged()
		time.Sleep(200 * time.Millisecond)
		c.Stop()
		if n := heard.Load(); n != 0 {
			t.Fatalf("%d datagrams to the relay without a gateway peer", n)
		}
		if err := c.Reload(); !errors.Is(err, ErrStopped) {
			t.Fatalf("a reload after stop: %v", err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines after stop, %d before\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
}

func TestChoiceCachedWithoutAllocations(t *testing.T) {
	g := testGenesis(t)
	l, err := chain.OpenLedger(filepath.Join(t.TempDir(), ledgerDir), g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON(gwHex)), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newChoices(filepath.Join(dir, GatewaysFile), g.Params.NetworkPrefix, 4, l, op.KeyID{9})
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	list, gen := c.Choice()
	if list != nil || gen != 1 {
		t.Fatalf("an unknown gateway: %v %d", list, gen)
	}
	if n := testing.AllocsPerRun(100, func() { c.Choice() }); n != 0 {
		t.Fatalf("%v allocations per cached choice", n)
	}
	if _, again := c.Choice(); again != gen {
		t.Fatalf("an unchanged table and file moved the generation to %d", again)
	}
	if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	if _, next := c.Choice(); next != gen+1 {
		t.Fatalf("a changed file kept the generation %d", next)
	}
}

func TestOwnGateway(t *testing.T) {
	g := testGenesis(t)
	l, err := chain.OpenLedger(filepath.Join(t.TempDir(), ledgerDir), g)
	if err != nil {
		t.Fatal(err)
	}
	s := l.State()
	me, other := s.AddSubject(pubOf(ptr(seeded(t, "me"))), []byte("me")), s.AddSubject(pubOf(ptr(seeded(t, "other"))), []byte("other"))
	era := s.AddEra(state.Era{RefAuthor: state.NoKey, RefCounter: 1, Subject: me, Issuer: state.NoEra, NodeLimit: 8, DeviceLimit: 8, FactLimit: 8, Term: g.Time + params.Day}, nil)
	n := uint64(0)
	node := func(name string, owner *state.KID) op.KeyID {
		n++
		k := pubOf(ptr(seeded(t, name)))
		wg := [op.WireGuardKeySize]byte{byte(n), 7}
		spec := state.NodeSpec{Key: k, KeyID: k.ID(), WireGuard: wg, WireGuardID: op.WireGuardID(&wg), Name: []byte(name)}
		if owner != nil {
			spec.Personal, spec.Subject = true, *owner
		} else {
			spec.Area = path("servers")
		}
		s.AddNode(state.Fact{RefAuthor: me, RefCounter: n, Basis: era, Author: me}, &spec)
		return k.ID()
	}
	phone, mac, theirs, server, router := node("phone", &me), node("mac", &me), node("theirs", &other), node("server", nil), node("router", nil)
	for _, tc := range []struct {
		name     string
		self, gw op.KeyID
		want     bool
	}{
		{"the owner's other personal device", phone, mac, true},
		{"the phone itself", phone, phone, false},
		{"another subject's personal device", phone, theirs, false},
		{"a device in an area", phone, server, false},
		{"a subject's key", phone, s.Key(me).ID, false},
		{"an unknown key", phone, op.KeyID{9}, false},
		{"a phone in an area", server, mac, false},
		{"a phone and a gateway in an area", server, router, false},
		{"an unknown phone", op.KeyID{9}, mac, false},
	} {
		if _, got := ownGateway(s, tc.self, tc.gw); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if !tc.want && offered(s, l.Chain().Table(), g.Params.NetworkPrefix, tc.self, tc.gw) != nil {
			t.Errorf("%s: prefixes offered", tc.name)
		}
	}
}

func ptr[T any](v T) *T { return &v }

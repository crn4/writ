package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func routesJSON(pairs ...string) string {
	var b strings.Builder
	b.WriteString(`{"routes": [`)
	for i := 0; i < len(pairs); i += 2 {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, `{"gateway": %q, "prefix": %q}`, pairs[i], pairs[i+1])
	}
	b.WriteString("]}")
	return b.String()
}

func TestChoiceFile(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	dir := t.TempDir()
	path := filepath.Join(dir, RoutesFile)
	other := strings.Repeat("02", 32)
	for _, tc := range []struct {
		name string
		body string
		want []string
		err  error
	}{
		{"no file", "", nil, nil},
		{"no routes", `{"routes": []}`, nil, nil},
		{"two prefixes through one gateway", routesJSON(gwHex, "10.14.0.175/32", gwHex, "172.24.0.0/14"), []string{"10.14.0.175/32", "172.24.0.0/14"}, nil},
		{"two gateways", routesJSON(gwHex, "10.14.0.0/24", other, "10.15.0.0/24"), []string{"10.14.0.0/24", "10.15.0.0/24"}, nil},
		{"an IPv6 prefix", routesJSON(gwHex, "2001:db8::/32"), nil, ErrRoutes},
		{"exit", routesJSON(gwHex, "0.0.0.0/0", gwHex, "::/0"), nil, ErrRoutes},
		{"an IPv4 default", routesJSON(gwHex, "0.0.0.0/0"), nil, dataplane.ErrChoice},
		{"overlapping prefixes", routesJSON(gwHex, "10.0.0.0/8", other, "10.14.0.0/24"), nil, dataplane.ErrChoice},
		{"client addresses", routesJSON(gwHex, "100.64.0.0/16"), nil, dataplane.ErrChoice},
		{"loopback", routesJSON(gwHex, "127.0.0.1/32"), nil, dataplane.ErrChoice},
		{"link-local", routesJSON(gwHex, "169.254.0.0/16"), nil, dataplane.ErrChoice},
		{"multicast", routesJSON(gwHex, "224.0.0.0/4"), nil, dataplane.ErrChoice},
		{"the network's addresses", routesJSON(gwHex, "fd01:203:405::/64"), nil, dataplane.ErrChoice},
		{"a prefix with host bits", routesJSON(gwHex, "10.14.0.1/24"), nil, dataplane.ErrChoice},
		{"a short gateway", routesJSON("0101", "10.14.0.0/24"), nil, routes.ErrFile},
		{"an unknown field", `{"routes": [], "exit": true}`, nil, routes.ErrFile},
		{"a second value", `{"routes": []} {}`, nil, routes.ErrFile},
		{"too large", `{"routes": []}` + strings.Repeat(" ", maxRoutesFile), nil, routes.ErrFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(path)
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			list, err := readChoice(path, network, 4)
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
				if prefixString(list[i].Prefix) != tc.want[i] {
					t.Fatalf("%v", list)
				}
			}
		})
	}
	if err := os.WriteFile(path, []byte(routesJSON(gwHex, "10.1.0.0/16", gwHex, "10.2.0.0/16", gwHex, "10.3.0.0/16", gwHex, "10.4.0.0/16", gwHex, "10.5.0.0/16")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readChoice(path, network, 4); !errors.Is(err, dataplane.ErrChoice) {
		t.Fatalf("more than the limit: %v", err)
	}
}

func TestChoiceReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, RoutesFile)
	c := newChoices(path, params.ULA{0xfd}, 4)
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	if list, gen := c.Choice(); list != nil || gen != 0 || c.failure() != "" {
		t.Fatalf("no file: %v %d", list, gen)
	}
	write(routesJSON(gwHex, "10.14.0.0/24"))
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	first, gen := c.Choice()
	if len(first) != 1 || gen != 1 {
		t.Fatalf("one route: %v %d", first, gen)
	}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	if _, again := c.Choice(); again != gen {
		t.Fatalf("the same file moved the generation to %d", again)
	}
	write(routesJSON(gwHex, "2001:db8::/32"))
	if err := c.load(); !errors.Is(err, ErrRoutes) || c.failure() == "" {
		t.Fatalf("an IPv6 route: %v", err)
	}
	if list, kept := c.Choice(); len(list) != 1 || list[0] != first[0] || kept != gen {
		t.Fatalf("a refused file replaced the choice: %v %d", list, kept)
	}
	os.Remove(path)
	if err := c.load(); err != nil || c.failure() != "" {
		t.Fatal(err)
	}
	if list, now := c.Choice(); list != nil || now != gen+1 {
		t.Fatalf("a removed file: %v %d", list, now)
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
	got := gatewayPeers(peers, id, &server, via)
	k := op.KeyID{2}
	if len(got) != 1 || got[0].wg != [32]byte{2} || got[0].node != k || got[0].target != relay.Target(via, &k) {
		t.Fatalf("gateways %+v", got)
	}
	if got := gatewayPeers(peers, id, &server, netip.AddrPort{}); got != nil {
		t.Fatalf("gateways without a relay: %+v", got)
	}
	e := &endpoints{at: "192.0.2.1:51820"}
	e.server.Store(&server)
	gws := gatewayPeers(peers, id, nil, via)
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

func TestPendingRoutes(t *testing.T) {
	gw := op.KeyID{1}
	choice := []dataplane.Choice{{Gateway: gw, Prefix: must(routes.ParsePrefix("10.14.0.0/24"))}}
	var v *view
	got, cands := v.status(choice)
	if len(got) != 1 || got[0].State != pending || got[0].Prefix != "10.14.0.0/24" || got[0].Gateway != strings.Repeat("01", 1)+strings.Repeat("00", 31) || cands != nil {
		t.Fatalf("%+v %+v", got, cands)
	}
	v = &view{chosen: choice, states: []dataplane.ChoiceState{dataplane.ChoiceNoAllow}, names: []named{{gw, "mac.me.user.writ.internal"}},
		candidates: []Route{{Gateway: "x", Prefix: "10.14.0.0/24", State: "in force"}}}
	got, cands = v.status(append(choice, dataplane.Choice{Gateway: gw, Prefix: must(routes.ParsePrefix("10.15.0.0/24"))}))
	if got[0].State != "no Allow to the prefix" || got[0].Name != "mac.me.user.writ.internal" || got[1].State != pending || len(cands) != 1 {
		t.Fatalf("%+v %+v", got, cands)
	}
}

func TestCandidateOverlap(t *testing.T) {
	gw, other := op.KeyID{1}, op.KeyID{2}
	chosen := []dataplane.Choice{{Gateway: gw, Prefix: must(routes.ParsePrefix("10.14.0.0/24"))}}
	for _, tc := range []struct {
		pair dataplane.Choice
		want bool
	}{
		{dataplane.Choice{Gateway: gw, Prefix: must(routes.ParsePrefix("10.14.0.0/24"))}, false},
		{dataplane.Choice{Gateway: other, Prefix: must(routes.ParsePrefix("10.14.0.0/24"))}, true},
		{dataplane.Choice{Gateway: other, Prefix: must(routes.ParsePrefix("10.0.0.0/8"))}, true},
		{dataplane.Choice{Gateway: gw, Prefix: must(routes.ParsePrefix("10.14.0.7/32"))}, true},
		{dataplane.Choice{Gateway: other, Prefix: must(routes.ParsePrefix("10.15.0.0/24"))}, false},
	} {
		if got := overlapsChosen(chosen, &tc.pair); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.pair, got, tc.want)
		}
	}
}

func withRelay(t *testing.T, raw []byte, via netip.AddrPort) []byte {
	t.Helper()
	var b bundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Relay = via.String()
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
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RoutesFile), []byte(routesJSON(gwHex, "10.14.0.0/24")), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(b, k)
	if err != nil || info.Relay != at.String() {
		t.Fatalf("inspect %+v %v", info, err)
	}
	before := runtime.NumGoroutine()
	addr := address(t, b, k)
	for range 2 {
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), system{})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
		st := c.Status()
		if !st.Running || st.Relay != at.String() || st.Registered || st.IPv4 != "" || len(st.Routes) != 1 || st.Routes[0].State != pending || st.RoutesError != "" {
			t.Fatalf("status %+v", st)
		}
		if err := os.WriteFile(filepath.Join(dir, RoutesFile), []byte(routesJSON(gwHex, "fd00::/8")), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload(); err == nil || c.Status().RoutesError == "" || len(c.Status().Routes) != 1 {
			t.Fatalf("a refused reload: %v %+v", err, c.Status())
		}
		if err := os.WriteFile(filepath.Join(dir, RoutesFile), []byte(routesJSON(gwHex, "10.14.0.0/24")), 0o600); err != nil {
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

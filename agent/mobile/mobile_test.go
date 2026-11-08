package mobile

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func seeded(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubOf(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func makeBundle(t testing.TB, g *genesis.Genesis, url string, anchorKeys []genesis.Key, height uint64, hash [32]byte, server op.PubKey, at netip.AddrPort, name string) []byte {
	t.Helper()
	gj, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle.Bundle{Version: bundle.Version, Network: string(g.Params.NetworkName.Bytes()), Genesis: gj, Anchor: bundle.Anchor{URL: url, Keys: anchorKeys},
		TrustHeight: height, TrustHash: hex.EncodeToString(hash[:]),
		Server: bundle.Server{Node: genesis.KeyOf(server), Endpoint: at.String(), Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, server.Bytes)).String(),
			Name: name}}
	raw, err := bundle.Marshal(&b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testGenesis(t testing.TB) *genesis.Genesis {
	t.Helper()
	root, validator, fr := seeded(t, "root"), seeded(t, "validator"), seeded(t, "freshness")
	return &genesis.Genesis{ChainID: "writ-test", Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pubOf(&root))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(pubOf(&validator).Bytes), Freshness: genesis.KeyOf(pubOf(&fr))}}}
}

func offline(t testing.TB, trust uint64) []byte {
	t.Helper()
	g := testGenesis(t)
	fr, srv := seeded(t, "freshness"), seeded(t, "server")
	return makeBundle(t, g, "https://127.0.0.1:1", []genesis.Key{genesis.KeyOf(pubOf(&fr))}, trust, [32]byte{1}, pubOf(&srv),
		netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal")
}

func newKeys(t testing.TB) []byte {
	t.Helper()
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func netTUN(addr *netip.Addr, tnet **netstack.Net) OpenTUN {
	return func(mtu int) (tun.Device, error) {
		td, n, err := netstack.CreateNetTUN([]netip.Addr{*addr}, nil, mtu)
		if tnet != nil {
			*tnet = n
		}
		return td, err
	}
}

func address(t testing.TB, rawBundle, rawKeys []byte) netip.Addr {
	t.Helper()
	info, err := Inspect(rawBundle, rawKeys)
	if err != nil {
		t.Fatal(err)
	}
	return netip.MustParseAddr(info.Address)
}

func TestSettings(t *testing.T) {
	d := DefaultSettings()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if d.MaxAnswer != 5<<20 || d.MemoryLimit != 30<<20 || d.Freshness.TTL != config.Duration(5*time.Minute) {
		t.Fatalf("defaults %+v", d)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, SettingsFile)
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"a short TTL", `{"freshness": {"ttl": "8s", "slack": "3s", "timeout": "2s"}}`, true},
		{"an unknown field", `{"ttl": "8s"}`, false},
		{"a second value", `{} {}`, false},
		{"slack of half the TTL", `{"freshness": {"ttl": "8s", "slack": "4s", "timeout": "2s"}}`, false},
		{"an answer bound below 64 KiB", `{"max_answer": 1000}`, false},
		{"an answer bound above 64 MiB", `{"max_answer": 100000000}`, false},
		{"no tick", `{"loop": {"tick": "0s", "sweep": "10s", "step": "5s"}}`, false},
		{"a small MTU", `{"mtu": 1000}`, false},
		{"no log", `{"log_lines": 0}`, false},
		{"a negative memory limit", `{"memory_limit": -1}`, false},
		{"no header check", `{"header_check_timeout": "0s"}`, false},
		{"no relay registration", `{"relay_register": "0s"}`, false},
		{"no relay timeout", `{"relay_timeout": "0s"}`, false},
		{"registrations too often", `{"relay_register": "500ms", "relay_timeout": "100ms"}`, false},
		{"a relay timeout as long as the registration interval", `{"relay_register": "5s", "relay_timeout": "5s"}`, false},
		{"no routes", `{"routes_max": 0}`, false},
		{"too many routes", `{"routes_max": 257}`, false},
		{"no reload timeout", `{"reload_timeout": "0s"}`, false},
		{"a fallback resolver with a port", `{"freshness": {"ttl": "8s", "slack": "3s", "timeout": "2s"}, "dns_fallback": ["127.0.0.1:5353", "2606:4700:4700::1111"]}`, true},
		{"no fallback resolver", `{"freshness": {"ttl": "8s", "slack": "3s", "timeout": "2s"}, "dns_fallback": []}`, true},
		{"a fallback resolver by name", `{"dns_fallback": ["one.one.one.one"]}`, false},
		{"a fallback resolver on port 0", `{"dns_fallback": ["1.1.1.1:0"]}`, false},
		{"a fallback resolver with a zone", `{"dns_fallback": ["fe80::1%en0"]}`, false},
		{"five fallback resolvers", `{"dns_fallback": ["1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8", "8.8.4.4"]}`, false},
		{"no gateway wait", `{"dns_gateway_wait": "0s"}`, false},
		{"no fallback timeout", `{"dns_fallback_timeout": "0s"}`, false},
		{"no DNS queries in flight", `{"dns_inflight": 0}`, false},
		{"an online threshold", `{"freshness": {"ttl": "8s", "slack": "3s", "timeout": "2s"}, "online": "90s"}`, true},
		{"no online threshold", `{"online": "0s"}`, false},
		{"an online threshold in parts of a second", `{"online": "1500ms"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := loadSettings(path)
			if (err == nil) != tc.ok {
				t.Fatalf("%v", err)
			}
			if tc.ok && s.Freshness.TTL != config.Duration(8*time.Second) {
				t.Fatalf("settings %+v", s)
			}
		})
	}
	if s, err := loadSettings(filepath.Join(dir, "none")); err != nil || !reflect.DeepEqual(s, DefaultSettings()) {
		t.Fatalf("a missing file: %v", err)
	}
}

func ledgerHeight(t *testing.T, dir string) (uint64, bool) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, ledgerDir)); err != nil {
		return 0, false
	}
	l, err := ledger.Open(filepath.Join(dir, ledgerDir), nil)
	if err != nil {
		t.Fatal(err)
	}
	return l.Height(), true
}

func TestStartingOver(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	n, err := bundle.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := keys.Parse(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r, fresh, err := prepare(dir, n, pk)
	if err != nil || !fresh || r.trust.Height != 5 || r.trust.Hash != [32]byte{1} {
		t.Fatalf("first: %+v %v %v", r, fresh, err)
	}
	if _, err := openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, freshFile)
	write := func() {
		if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	head := root{identity: r.identity, trust: r.trust}
	head.trust.Height, head.trust.Hash = 9, [32]byte{9}
	if err := saveRoot(dir, &head); err != nil {
		t.Fatal(err)
	}
	r, fresh, err = prepare(dir, n, pk)
	if err != nil || fresh || r.trust.Height != 9 || r.trust.Hash != [32]byte{9} {
		t.Fatalf("the same network and keys: %+v %v %v", r, fresh, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the same network and keys started over")
	}
	other, _ := keys.Parse(newKeys(t))
	newer, _ := bundle.Parse(offline(t, 6))
	wg := *pk
	wg.WireGuard[1] ^= 1
	for _, tc := range []struct {
		name string
		n    *bundle.Network
		k    *keys.Keys
		file []byte
	}{
		{"other keys", n, other, nil},
		{"another WireGuard key", n, &wg, nil},
		{"another trusted block", newer, pk, nil},
		{"a damaged root file", n, pk, []byte("damaged")},
		{"a root file of another version", n, pk, append([]byte{0x84, 2}, head.append(nil)[2:]...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := prepare(dir, n, pk); err != nil {
				t.Fatal(err)
			}
			if _, err := openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
				t.Fatal(err)
			}
			write()
			if tc.file != nil {
				if err := os.WriteFile(filepath.Join(dir, rootFile), tc.file, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r, fresh, err := prepare(dir, tc.n, tc.k)
			if err != nil || !fresh || r.trust.Height != int64(tc.n.TrustHeight) {
				t.Fatalf("%+v %v %v", r, fresh, err)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the freshness file was kept")
			}
			if _, ok := ledgerHeight(t, dir); ok {
				t.Fatal("the ledger was kept")
			}
			again, fresh, err := prepare(dir, tc.n, tc.k)
			if err != nil || fresh || again != r {
				t.Fatalf("the new root was not saved: %v %v", fresh, err)
			}
		})
	}
}

func enrollDraft(t *testing.T, g *genesis.Genesis, node op.PubKey, wg [32]byte, kind op.Kind) []byte {
	t.Helper()
	ad := seeded(t, "admin")
	o := op.Op{ChainID: []byte(g.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: pubOf(&ad).ID(), HasEra: true, Era: op.EraRef{Counter: 1},
		Counter: 1, Kind: kind}
	switch kind {
	case op.KindEnroll:
		path, _ := op.NewPath("t1")
		o.Body.Enroll = op.Enroll{Node: node, WireGuard: wg, Owner: op.Owner{Area: path}, Name: []byte("phone")}
	case op.KindRetire:
		o.Body.Retire = op.Retire{Node: op.FactRef{Author: pubOf(&ad).ID(), Counter: 1}}
	}
	lim := g.Params.Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign(&ad, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return d.Append(nil)
}

func TestSign(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	n, _ := bundle.Parse(b)
	pk, _ := keys.Parse(k)
	node, wg := pk.NodePublic(), pk.WireGuardPublic()
	own := enrollDraft(t, &n.Genesis, node, wg, op.KindEnroll)
	text := base64.StdEncoding.EncodeToString(own)
	wrapped := text[:10] + "\n " + text[10:] + "\n"
	other := seeded(t, "other")
	foreignChain := *n
	foreignChain.Genesis.ChainID = "another"
	otherWG := wg
	otherWG[0] ^= 1
	for _, tc := range []struct {
		name  string
		draft []byte
		err   error
	}{
		{"own Enroll as text", []byte(text), nil},
		{"own Enroll as text over lines", []byte(wrapped), nil},
		{"own Enroll as bytes", own, nil},
		{"an Enroll of another node key", enrollDraft(t, &n.Genesis, pubOf(&other), wg, op.KindEnroll), ErrForeign},
		{"an Enroll of another WireGuard key", enrollDraft(t, &n.Genesis, node, otherWG, op.KindEnroll), ErrForeign},
		{"an Enroll of another chain", enrollDraft(t, &foreignChain.Genesis, node, wg, op.KindEnroll), ErrForeign},
		{"a Retire", enrollDraft(t, &n.Genesis, node, wg, op.KindRetire), ErrForeign},
		{"not a draft", []byte("writ"), draft.ErrFormat},
		{"too long", bytes.Repeat([]byte("A"), maxDraft+1), ErrDraft},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Sign(b, k, tc.draft)
			if !errors.Is(err, tc.err) {
				t.Fatalf("%v, want %v", err, tc.err)
			}
			if err != nil {
				return
			}
			raw, err := base64.StdEncoding.DecodeString(string(out))
			if err != nil {
				t.Fatal(err)
			}
			lim := n.Genesis.Params.Limits
			d, err := draft.Decode(raw, &lim)
			if err != nil {
				t.Fatal(err)
			}
			signed := 0
			for i := range d.Slots() {
				if d.Signed(i) {
					signed++
				}
			}
			if signed != 2 || !d.Complete(1) {
				t.Fatalf("%d signatures", signed)
			}
			if _, err := Sign(b, k, out); !errors.Is(err, draft.ErrSigned) {
				t.Fatalf("signed twice: %v", err)
			}
			text, err := Describe(b, tc.draft)
			if err != nil || !strings.Contains(text, "enroll") || !strings.Contains(text, "phone") {
				t.Fatalf("%q %v", text, err)
			}
		})
	}
	if _, err := Sign(b, []byte("keys"), own); !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("broken keys: %v", err)
	}
	if _, err := Sign([]byte("{}"), k, own); !errors.Is(err, bundle.ErrInvalid) {
		t.Fatalf("a broken bundle: %v", err)
	}
}

func TestInspect(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	info, err := Inspect(b, k)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := bundle.Parse(b)
	pk, _ := keys.Parse(k)
	pub, err := PublicKeys(k)
	if err != nil {
		t.Fatal(err)
	}
	wg := pk.WireGuardPublic()
	if info.Network != "writ" || info.Domain != "writ.internal" || info.Prefix != "fd00::/48" || info.DNS != n.Address.String() || info.Server != n.Address.String() ||
		info.Address != netip.AddrFrom16(dataplane.Address(n.Genesis.Params.NetworkPrefix, pk.NodePublic().Bytes)).String() || info.MTU != 1280 ||
		info.Endpoint != "127.0.0.1:51820" || info.TrustHeight != 5 || info.ServerName != "server.infra.writ.internal" ||
		pub.Node != "ed25519:"+hex.EncodeToString(pk.NodePublic().Bytes) || pub.WireGuard != hex.EncodeToString(wg[:]) {
		t.Fatalf("info %+v, keys %+v", info, pub)
	}
	if info, err := Inspect(b, nil); err != nil || info.Address != "" {
		t.Fatalf("without keys: %+v %v", info, err)
	}
}

func TestEndpointOnlyForTheServer(t *testing.T) {
	e := &endpoints{at: "192.0.2.1:51820"}
	server, other := [32]byte{1}, [32]byte{2}
	if _, ok := e.Endpoint(&server); ok {
		t.Fatal("an endpoint before the plan")
	}
	e.server.Store(&server)
	if at, ok := e.Endpoint(&server); !ok || at != "192.0.2.1:51820" {
		t.Fatal("no endpoint for the server")
	}
	if _, ok := e.Endpoint(&other); ok {
		t.Fatal("the server's endpoint for another peer")
	}
}

func TestRing(t *testing.T) {
	r := newRing(3)
	if got := r.snapshot(); len(got) != 0 {
		t.Fatal(got)
	}
	for _, l := range []string{"a\n", "b\n", "c\n", "d\n", strings.Repeat("e", 2*maxLine)} {
		r.Write([]byte(l))
	}
	got := r.snapshot()
	if len(got) != 3 || got[0] != "c" || got[1] != "d" || len(got[2]) != maxLine {
		t.Fatal(got)
	}
}

func TestStartStopOffline(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	addr := address(t, b, k)
	for range 2 {
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), system{})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		st := c.Status()
		if !st.Running || st.Fresh || st.Up || st.Standing != "pending" || st.Height != 0 || st.Address != addr.String() || st.Heap == 0 || st.Goroutines == 0 {
			t.Fatalf("status %+v", st)
		}
		c.Wake()
		c.PathChanged()
		c.Stop()
		c.Stop()
		c.Wake()
		c.PathChanged()
		if st := c.Status(); st.Running {
			t.Fatalf("a stopped core runs: %+v", st)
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
	if _, err := start(dir, []byte("{}"), k, netTUN(&addr, nil), conn.NewDefaultBind(), system{}); !errors.Is(err, bundle.ErrInvalid) {
		t.Fatalf("a broken bundle: %v", err)
	}
	if _, err := start(dir, b, []byte("keys"), netTUN(&addr, nil), conn.NewDefaultBind(), system{}); !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("broken keys: %v", err)
	}
	opened := false
	failing := func(int) (tun.Device, error) { opened = true; return nil, errors.New("no tun") }
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"mtu": 10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(dir, b, k, failing, conn.NewDefaultBind(), system{}); !errors.Is(err, ErrSettings) || opened {
		t.Fatalf("invalid settings: %v", err)
	}
}

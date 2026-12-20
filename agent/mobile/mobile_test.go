package mobile

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/follow"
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

func anchorsOf(urls string) []bundle.Anchor {
	var out []bundle.Anchor
	for _, u := range strings.Split(urls, ",") {
		out = append(out, bundle.Anchor{URL: u})
	}
	return out
}

func makeBundle(t testing.TB, g *genesis.Genesis, url string, anchorKeys []genesis.Key, height uint64, hash [32]byte, server op.PubKey, at netip.AddrPort, name string) []byte {
	t.Helper()
	gj, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle.Bundle{Version: bundle.Version, Network: string(g.Params.NetworkName.Bytes()), Genesis: gj, Anchors: anchorsOf(url), AnchorKeys: anchorKeys,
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
		{"a short TTL", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}}`, true},
		{"the protocol's lag", `{"freshness": {"ttl": "8s", "slack": "30s", "timeout": "2s", "lag": "20s"}}`, true},
		{"a lag above the protocol's", `{"freshness": {"ttl": "8s", "slack": "30s", "timeout": "2s", "lag": "21s"}}`, false},
		{"an unknown field", `{"ttl": "8s"}`, false},
		{"a second value", `{} {}`, false},
		{"slack below the lag", `{"freshness": {"ttl": "8s", "slack": "4s", "timeout": "2s", "lag": "8s"}}`, false},
		{"slack below the lag and the longest counted answer", `{"freshness": {"ttl": "8s", "slack": "11s", "timeout": "2s", "lag": "8s"}}`, false},
		{"a timeout rounded up", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "1500ms", "lag": "8s"}}`, true},
		{"no freshness log interval", `{"freshness": {"log_every": "0s"}}`, false},
		{"a fractional freshness log interval", `{"freshness": {"log_every": "1500ms"}}`, false},
		{"a freshness log interval", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s", "log_every": "2s"}}`, true},
		{"an answer bound below 64 KiB", `{"max_answer": 1000}`, false},
		{"an answer bound above 64 MiB", `{"max_answer": 100000000}`, false},
		{"snapshots off", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "snapshot": false}`, true},
		{"no snapshot bound", `{"max_snapshot": 0}`, false},
		{"a snapshot bound above 256 MiB", `{"max_snapshot": 268435457}`, false},
		{"no snapshot timeout", `{"snapshot_timeout": "0s"}`, false},
		{"more than 64 threads", `{"procs": 65}`, false},
		{"no tick", `{"loop": {"tick": "0s", "sweep": "10s", "step": "5s"}}`, false},
		{"a short idle of a closed TCP flow", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "filter": {"idle_tcp": "1m", "idle_tcp_closed": "1m"}}`, true},
		{"no idle of a closed TCP flow", `{"filter": {"idle_tcp_closed": "0s"}}`, false},
		{"a closed TCP flow idle longer than an open one", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "filter": {"idle_tcp": "1m", "idle_tcp_closed": "61s"}}`, true},
		{"a short TCP idle from before the closed idle", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "filter": {"idle_tcp": "1m"}}`, true},
		{"a small MTU", `{"mtu": 1000}`, false},
		{"no log", `{"log_lines": 0}`, false},
		{"a negative memory limit", `{"memory_limit": -1}`, false},
		{"no header check", `{"header_check_timeout": "0s"}`, false},
		{"no relay registration", `{"relay_register": "0s"}`, false},
		{"no relay switch", `{"relay_switch": 0}`, false},
		{"a relay switch at every failure", `{"relay_switch": 1}`, false},
		{"no witness timeout", `{"witness_timeout": "0s"}`, false},
		{"no relay timeout", `{"relay_timeout": "0s"}`, false},
		{"registrations too often", `{"relay_register": "500ms", "relay_timeout": "100ms"}`, false},
		{"a relay timeout as long as the registration interval", `{"relay_register": "5s", "relay_timeout": "5s"}`, false},
		{"no routes", `{"routes_max": 0}`, false},
		{"too many routes", `{"routes_max": 257}`, false},
		{"server checks too often", `{"server_check": "50ms"}`, false},
		{"a server switch below 8s", `{"server_switch": "7s"}`, false},
		{"a server switch below the check", `{"server_check": "9s", "server_switch": "8s"}`, false},
		{"a server session below 190s", `{"server_session": "189s"}`, false},
		{"server lookups below 2m", `{"server_lookup": "119s"}`, false},
		{"the shortest server timers", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "server_check": "100ms", "server_switch": "8s", "server_session": "190s", "server_lookup": "2m"}`, true},
		{"no reload timeout", `{"reload_timeout": "0s"}`, false},
		{"the removed public fallback", `{"dns_fallback": ["1.1.1.1"]}`, false},
		{"no gateway wait", `{"dns_gateway_wait": "0s"}`, false},
		{"no DNS queries in flight", `{"dns_inflight": 0}`, false},
		{"an online threshold", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "online": "90s"}`, true},
		{"no online threshold", `{"online": "0s"}`, false},
		{"a trusting period beyond an anchor's tenure", `{"trust_period": "721h"}`, false},
		{"a relay port", `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s"}, "relay_port": 26662}`, true},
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
	if err != nil || !fresh || r.trust != (follow.Trust{}) {
		t.Fatalf("first: %+v %v %v", r, fresh, err)
	}
	if _, err := chain.OpenLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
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
		{"a damaged root file", n, pk, []byte("damaged")},
		{"a root file of another version", n, pk, append([]byte{0x84, 3}, head.append(nil)[2:]...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := prepare(dir, n, pk); err != nil {
				t.Fatal(err)
			}
			if _, err := chain.OpenLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
				t.Fatal(err)
			}
			write()
			if tc.file != nil {
				if err := os.WriteFile(filepath.Join(dir, rootFile), tc.file, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r, fresh, err := prepare(dir, tc.n, tc.k)
			if err != nil || !fresh || r.trust != (follow.Trust{}) {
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

func TestPackageNeverRewritesTheRoot(t *testing.T) {
	pk, err := keys.Parse(newKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	g := testGenesis(t)
	fr, srv := seeded(t, "freshness"), seeded(t, "server")
	at := func(h uint64, hash [32]byte) *bundle.Network {
		n, err := bundle.Parse(makeBundle(t, g, "https://127.0.0.1:1", []genesis.Key{genesis.KeyOf(pubOf(&fr))}, h, hash, pubOf(&srv),
			netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal"))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, freshFile)
	start := func(n *bundle.Network) (root, bool) {
		t.Helper()
		r, fresh, err := prepare(dir, n, pk)
		if err != nil {
			t.Fatal(err)
		}
		return r, fresh
	}
	first, fresh := start(at(5, [32]byte{1}))
	if !fresh {
		t.Fatal("a new directory was not fresh")
	}
	if _, err := chain.OpenLedger(filepath.Join(dir, ledgerDir), g); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		n    *bundle.Network
	}{
		{"a far higher trusted block", at(1<<40, [32]byte{7})},
		{"a higher trusted block", at(7, [32]byte{7})},
		{"the same height, another hash", at(5, [32]byte{2})},
		{"a lower trusted block", at(3, [32]byte{3})},
	} {
		r, fresh := start(c.n)
		if fresh || r != first {
			t.Fatalf("%s: %+v fresh %v, want %+v", c.name, r, fresh, first)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("%s: the saved freshness round was wiped", c.name)
		}
		if _, ok := ledgerHeight(t, dir); !ok {
			t.Fatalf("%s: the ledger was wiped", c.name)
		}
	}
	n := at(5, [32]byte{1})
	b := first.append(nil)
	b[1] = 1
	if err := os.WriteFile(filepath.Join(dir, rootFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, fresh := start(n); !fresh {
		t.Fatal("a root file of another version was kept")
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok := ledgerHeight(t, dir); ok {
		t.Fatal("Reset kept the ledger")
	}
	if _, fresh := start(n); !fresh {
		t.Fatal("after Reset the root was kept")
	}
}

func TestTrustFor(t *testing.T) {
	saved := follow.Trust{Height: 5, Hash: [32]byte{5}}
	pkg := func(h uint64, hash byte) *bundle.Network {
		return &bundle.Network{TrustHeight: h, TrustHash: [32]byte{hash}}
	}
	for _, c := range []struct {
		name   string
		n      *bundle.Network
		ledger uint64
		want   follow.Trust
	}{
		{"above the saved block and the ledger", pkg(10, 10), 5, follow.Trust{Height: 10, Hash: [32]byte{10}}},
		{"above both, the ledger past the saved block", pkg(7, 7), 6, follow.Trust{Height: 7, Hash: [32]byte{7}}},
		{"at the ledger's height", pkg(10, 10), 10, saved},
		{"below the ledger", pkg(10, 10), 12, saved},
		{"the saved height, another hash", pkg(5, 6), 3, saved},
		{"below the saved block", pkg(4, 4), 3, saved},
	} {
		if got := trustFor(c.n, saved, c.ledger); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		name   string
		n      *bundle.Network
		ledger uint64
	}{
		{"no verified block yet, a new ledger", pkg(5, 5), 0},
		{"no verified block yet, a ledger past the package", pkg(5, 5), 9},
	} {
		if got, want := trustFor(c.n, follow.Trust{}, c.ledger), (follow.Trust{Height: 5, Hash: [32]byte{5}}); got != want {
			t.Errorf("%s: %+v, want %+v", c.name, got, want)
		}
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
	var raw bundle.Bundle
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw.Anchors = []bundle.Anchor{{URL: "https://127.0.0.1:1", Relay: "192.0.2.8:26662"}, {URL: "https://127.0.0.2:1"}, {URL: "https://127.0.0.3:1", Relay: "192.0.2.8:26662"}, {URL: "https://127.0.0.4:1", Relay: "192.0.2.9:26662"}}
	many, err := bundle.Marshal(&raw)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := Inspect(many, nil); err != nil || info.Anchor != "https://127.0.0.1:1, https://127.0.0.2:1, https://127.0.0.3:1, https://127.0.0.4:1" || info.Relay != "192.0.2.8:26662, 192.0.2.9:26662" {
		t.Fatalf("four anchors, two relays: %+v %v", info, err)
	}
	if _, err := Inspect([]byte(`{"version": 1, "anchor": {"url": "https://127.0.0.1:1"}}`), nil); !errors.Is(err, bundle.ErrVersion1) {
		t.Fatalf("a package of the first version: %v", err)
	}
}

func TestEndpointOnlyForTheServer(t *testing.T) {
	e := &endpoints{}
	e.at.Store(&serverAt{at: "192.0.2.1:51820"})
	server, other := [32]byte{1}, [32]byte{2}
	if _, ok := e.Endpoint(&server); ok {
		t.Fatal("an endpoint before the plan")
	}
	e.key.Store(&server)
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
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	addr := address(t, b, k)
	for range 2 {
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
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
	if _, err := start(dir, []byte("{}"), k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{}); !errors.Is(err, bundle.ErrInvalid) {
		t.Fatalf("a broken bundle: %v", err)
	}
	if _, err := start(dir, b, []byte("keys"), netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{}); !errors.Is(err, keys.ErrFormat) {
		t.Fatalf("broken keys: %v", err)
	}
	opened := false
	failing := func(int) (tun.Device, error) { opened = true; return nil, errors.New("no tun") }
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"mtu": 10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(dir, b, k, failing, conn.NewDefaultBind(), clock.System{}); !errors.Is(err, ErrSettings) || opened {
		t.Fatalf("invalid settings: %v", err)
	}
}

func TestWakeDropsIdleAnchorConnections(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	var accepted atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			accepted.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	get := func() bool {
		reused := false
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return reused
	}
	for i, step := range []struct {
		name   string
		before func()
		reused bool
		conns  int32
	}{
		{"first", func() {}, false, 1},
		{"idle", func() {}, true, 1},
		{"after Wake", c.Wake, false, 2},
		{"idle after Wake", func() {}, true, 2},
		{"after PathChanged", c.PathChanged, false, 3},
	} {
		step.before()
		if reused := get(); reused != step.reused || accepted.Load() != step.conns {
			t.Fatalf("step %d %s: reused %v, %d connections, want %v and %d", i, step.name, reused, accepted.Load(), step.reused, step.conns)
		}
	}
}

func TestBogusFirstPackageDoesNotStick(t *testing.T) {
	pk, err := keys.Parse(newKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	g := testGenesis(t)
	fr, srv := seeded(t, "freshness"), seeded(t, "server")
	at := func(h uint64, hash [32]byte) *bundle.Network {
		n, err := bundle.Parse(makeBundle(t, g, "https://127.0.0.1:1", []genesis.Key{genesis.KeyOf(pubOf(&fr))}, h, hash, pubOf(&srv),
			netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal"))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	working := at(5, [32]byte{1})
	for _, bogus := range []*bundle.Network{at(1<<40, [32]byte{0xee}), at(50, [32]byte{0xab})} {
		dir := t.TempDir()
		if _, fresh, err := prepare(dir, bogus, pk); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
		l, err := chain.OpenLedger(filepath.Join(dir, ledgerDir), g)
		if err != nil {
			t.Fatal(err)
		}
		r, fresh, err := prepare(dir, working, pk)
		if err != nil || fresh {
			t.Fatal(fresh, err)
		}
		if got := trustFor(working, r.trust, l.Height()); got.Height != 5 || got.Hash != ([32]byte{1}) {
			t.Fatalf("after a bogus first package %d the working package is not used: %+v", bogus.TrustHeight, got)
		}
	}
}

func TestDecodeRoot(t *testing.T) {
	good := root{identity: [32]byte{1}, trust: follow.Trust{Height: 7, Hash: [32]byte{7}}}
	empty := root{identity: [32]byte{1}}
	with := func(r root, version byte) []byte {
		b := r.append(nil)
		b[1] = version
		return b
	}
	for _, c := range []struct {
		name    string
		b       []byte
		want    root
		version uint64
		ok      bool
	}{
		{"current", with(good, rootVersion), good, rootVersion, true},
		{"current, no verified block", with(empty, rootVersion), empty, rootVersion, true},
		{"first version", with(good, 1), root{}, 0, false},
		{"no block but a hash", with(root{identity: [32]byte{1}, trust: follow.Trust{Hash: [32]byte{2}}}, rootVersion), root{}, 0, false},
		{"an unknown version", with(good, 3), root{}, 0, false},
		{"a trailing byte", append(with(good, rootVersion), 0), root{}, 0, false},
		{"cut short", with(good, rootVersion)[:20], root{}, 0, false},
		{"empty", nil, root{}, 0, false},
	} {
		r, err := decodeRoot(c.b)
		if (err == nil) != c.ok || c.ok && r != c.want {
			t.Errorf("%s: %+v %v", c.name, r, err)
		}
	}
}

func TestUnverified(t *testing.T) {
	for _, c := range []struct {
		name   string
		trust  follow.Trust
		ledger uint64
		want   bool
	}{
		{"a new ledger", follow.Trust{}, 0, false},
		{"a ledger past the genesis with no verified head", follow.Trust{}, 7, true},
		{"a verified head", follow.Trust{Height: 5, Hash: [32]byte{5}}, 7, false},
	} {
		if got := unverified(&root{trust: c.trust}, c.ledger); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func FuzzDecodeRoot(f *testing.F) {
	r := root{identity: [32]byte{1}, trust: follow.Trust{Height: 7, Hash: [32]byte{7}}}
	f.Add(r.append(nil))
	f.Add((&root{identity: [32]byte{1}}).append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := decodeRoot(b)
		if err != nil {
			return
		}
		if r.trust.Height < 0 || r.trust.Height == 0 && r.trust.Hash != [32]byte{} {
			t.Fatalf("accepted %+v", r)
		}
		out := r.append(nil)
		if string(out) != string(b) {
			t.Fatalf("not canonical: %x from %x", out, b)
		}
	})
}

func TestPhoneRebuildsALedgerWithoutGenesis(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	c.Stop()
	if err := os.Remove(filepath.Join(dir, ledgerDir, ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
	c, err = start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatalf("a ledger without a genesis is not built again: %v", err)
	}
	c.Stop()
	if _, err := os.Stat(filepath.Join(dir, ledgerDir, ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, ledgerDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ledgerDir), []byte("not a ledger"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{}); err == nil {
		t.Fatal("a core started with a file in place of its ledger")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, ledgerDir)); err != nil || string(raw) != "not a ledger" {
		t.Fatalf("the file in place of the ledger: %q %v", raw, err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, LogFile)); err != nil || !strings.Contains(string(raw), "the core did not start") {
		t.Fatalf("the log of a failed start: %v\n%s", err, raw)
	}
}

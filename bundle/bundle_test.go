package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func pub(t testing.TB, seed string) op.PubKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func valid(t testing.TB) *Bundle {
	t.Helper()
	g := genesis.Genesis{ChainID: "writ-test", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(t, "root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(pub(t, "validator").Bytes), Freshness: genesis.KeyOf(pub(t, "anchor"))}}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	gj, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	srv := pub(t, "server")
	return &Bundle{Version: Version, Network: "writ", Genesis: gj, Anchors: []Anchor{{URL: "https://192.0.2.20:26658"}}, AnchorKeys: []genesis.Key{genesis.KeyOf(pub(t, "anchor"))},
		TrustHeight: 42, TrustHash: strings.Repeat("ab", 32),
		Server: Server{Node: genesis.KeyOf(srv), Endpoint: "192.0.2.7:51820", Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, srv.Bytes)).String(),
			Name: "server.infra.writ.internal"}}
}

func TestParse(t *testing.T) {
	good := valid(t)
	raw, err := Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	n, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n.Name != "writ" || n.TrustHeight != 42 || hex.EncodeToString(n.TrustHash[:]) != good.TrustHash || n.Endpoint.String() != "192.0.2.7:51820" ||
		n.Address.String() != good.Server.Address || n.ServerName != good.Server.Name || !slices.Equal(n.URLs(), []string{good.Anchors[0].URL}) || string(n.ChainID()) != "writ-test" ||
		!bytes.Equal(n.Server.Bytes, pub(t, "server").Bytes) || len(n.Keys) != 1 || len(n.Relays()) != 0 || bytes.Contains(raw, []byte(`"relay"`)) {
		t.Fatalf("parsed %+v", n)
	}
	relayed := valid(t)
	relayed.Anchors = []Anchor{{URL: "https://192.0.2.21:26658", Relay: "192.0.2.8:26662"}, {URL: "https://192.0.2.22:26658"}, {URL: "https://192.0.2.23:26658", Relay: "192.0.2.9:26662"}}
	n, err = Parse(must(Marshal(relayed)))
	if err != nil || len(n.Anchors) != 3 || !n.HasURL("https://192.0.2.22:26658") || n.HasURL("https://192.0.2.24:26658") ||
		len(n.Relays()) != 2 || n.Relays()[0].String() != "192.0.2.8:26662" || n.Relays()[1].String() != "192.0.2.9:26662" {
		t.Fatalf("a package with three anchors and two relays: %+v %v", n, err)
	}
	for _, c := range []struct {
		relays []string
		port   uint16
	}{
		{nil, 0},
		{[]string{"192.0.2.8:26662", "", "192.0.2.9:26662"}, 26662},
		{[]string{"", "[2001:db8::1]:8443", ""}, 8443},
	} {
		b := valid(t)
		b.Anchors = []Anchor{{URL: "https://192.0.2.21:26658"}, {URL: "https://192.0.2.22:26658"}, {URL: "https://192.0.2.23:26658"}}
		for i, r := range c.relays {
			b.Anchors[i].Relay = r
		}
		if n, err := Parse(must(Marshal(b))); err != nil || n.RelayPort() != c.port {
			t.Fatalf("relays %v: port %d, want %d: %v", c.relays, n.RelayPort(), c.port, err)
		}
	}
	other := pub(t, "other")
	for _, tc := range []struct {
		name string
		edit func(b *Bundle)
	}{
		{"the first version", func(b *Bundle) { b.Version = 1 }},
		{"no trusted height", func(b *Bundle) { b.TrustHeight = 0 }},
		{"a trusted height out of range", func(b *Bundle) { b.TrustHeight = 1<<62 + 1 }},
		{"a short trusted hash", func(b *Bundle) { b.TrustHash = "abcd" }},
		{"a trusted hash not in hex", func(b *Bundle) { b.TrustHash = strings.Repeat("zz", 32) }},
		{"a plain anchor URL", func(b *Bundle) { b.Anchors[0].URL = "http://192.0.2.20:26658" }},
		{"an anchor URL with a trailing slash", func(b *Bundle) { b.Anchors[0].URL = "https://192.0.2.20:26658/" }},
		{"an anchor URL without a port", func(b *Bundle) { b.Anchors[0].URL = "https://192.0.2.20" }},
		{"an anchor by name", func(b *Bundle) { b.Anchors[0].URL = "https://anchor.example:26658" }},
		{"an anchor in 100.64.0.0/10", func(b *Bundle) { b.Anchors[0].URL = "https://100.64.0.1:26658" }},
		{"an anchor URL with a path", func(b *Bundle) { b.Anchors[0].URL = "https://192.0.2.20:26658/x" }},
		{"a relay in 100.64.0.0/10", func(b *Bundle) { b.Anchors[0].Relay = "100.64.0.1:26662" }},
		{"no anchor", func(b *Bundle) { b.Anchors = nil }},
		{"an anchor twice", func(b *Bundle) { b.Anchors = append(b.Anchors, b.Anchors[0]) }},
		{"an anchor twice in two spellings", func(b *Bundle) {
			b.Anchors = []Anchor{{URL: "https://[2001:db8::1]:26658"}, {URL: "https://[2001:DB8::1]:26658"}}
		}},
		{"too many anchors", func(b *Bundle) {
			for i := range maxAnchors {
				b.Anchors = append(b.Anchors, Anchor{URL: fmt.Sprintf("https://192.0.2.%d:26658", 100+i)})
			}
		}},
		{"no anchor key", func(b *Bundle) { b.AnchorKeys = nil }},
		{"too many anchor keys", func(b *Bundle) {
			for range MaxKeys {
				b.AnchorKeys = append(b.AnchorKeys, b.AnchorKeys[0])
			}
		}},
		{"a broken anchor key", func(b *Bundle) { b.AnchorKeys[0].Public = "00" }},
		{"another network name", func(b *Bundle) { b.Network = "other" }},
		{"relays on two ports", func(b *Bundle) {
			b.Anchors = []Anchor{{URL: "https://192.0.2.21:26658", Relay: "192.0.2.21:26662"}, {URL: "https://192.0.2.22:26658", Relay: "192.0.2.22:443"}}
		}},
		{"a broken genesis", func(b *Bundle) { b.Genesis = []byte(`{"chain_id": 1}`) }},
		{"a genesis without time", func(b *Bundle) {
			b.Genesis = bytes.Replace(b.Genesis, []byte(`"time": 1800000000`), []byte(`"time": 0`), 1)
		}},
		{"another server address", func(b *Bundle) {
			b.Server.Address = netip.AddrFrom16(dataplane.Address(params.ULA{0xfd, 1, 2, 3, 4, 5}, other.Bytes)).String()
		}},
		{"a server address that does not parse", func(b *Bundle) { b.Server.Address = "server" }},
		{"a broken server key", func(b *Bundle) { b.Server.Node.Alg = "rsa" }},
		{"a server endpoint by name", func(b *Bundle) { b.Server.Endpoint = "server.example:51820" }},
		{"a server endpoint without a port", func(b *Bundle) { b.Server.Endpoint = "192.0.2.7:0" }},
		{"an unspecified server endpoint", func(b *Bundle) { b.Server.Endpoint = "0.0.0.0:51820" }},
		{"a server name outside the zone", func(b *Bundle) { b.Server.Name = "server.infra.other.internal" }},
		{"a server name that is the zone", func(b *Bundle) { b.Server.Name = ".writ.internal" }},
		{"a server name with an empty label", func(b *Bundle) { b.Server.Name = "server..writ.internal" }},
		{"a server name with an upper case label", func(b *Bundle) { b.Server.Name = "Server.writ.internal" }},
		{"a server name with a long label", func(b *Bundle) { b.Server.Name = strings.Repeat("a", 64) + ".writ.internal" }},
		{"a relay by name", func(b *Bundle) { b.Anchors[0].Relay = "relay.example:26662" }},
		{"a relay without a port", func(b *Bundle) { b.Anchors[0].Relay = "192.0.2.8:0" }},
		{"an unspecified relay", func(b *Bundle) { b.Anchors[0].Relay = "0.0.0.0:26662" }},
		{"a multicast relay", func(b *Bundle) { b.Anchors[0].Relay = "224.0.0.1:26662" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := valid(t)
			tc.edit(b)
			if _, err := Marshal(b); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"an unknown field", bytes.Replace(raw, []byte(`"version"`), []byte(`"extra": 1, "version"`), 1)},
		{"a second value", append(bytes.Clone(raw), []byte(`{}`)...)},
		{"too long", append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxSize)...)},
		{"not JSON", []byte("writ")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestAnchorAddress(t *testing.T) {
	for _, c := range []struct {
		url string
		ok  bool
	}{
		{"https://192.0.2.1:26660", true},
		{"https://[2001:db8::1]:26660", true},
		{"https://127.0.0.1:26660", true},
		{"https://192.0.2.1:26660/", false},
		{"https://192.0.2.1:26660/rpc", false},
		{"https://192.0.2.1:26660?", false},
		{"https://192.0.2.1:26660?a=b", false},
		{"https://192.0.2.1:26660#x", false},
		{"https://u@192.0.2.1:26660", false},
		{"http://192.0.2.1:26660", false},
		{"https://192.0.2.1", false},
		{"https://192.0.2.1:0", false},
		{"https://0.0.0.0:26660", false},
		{"https://[::]:26660", false},
		{"https://[::ffff:192.0.2.1]:26660", false},
		{"https://[fe80::1]:26660", false},
		{"https://224.0.0.1:26660", false},
		{"https://100.64.0.2:26660", false},
		{"https://anchor.example:26660", false},
		{"junk", false},
	} {
		if _, ok := AnchorAddress(c.url); ok != c.ok {
			t.Errorf("%s: %v", c.url, ok)
		}
	}
}

func TestCheckAnchorsOneRelayPort(t *testing.T) {
	for _, c := range []struct {
		as  []Anchor
		err error
	}{
		{[]Anchor{{URL: "https://192.0.2.1:26660", Relay: "192.0.2.1:26662"}, {URL: "https://192.0.2.2:26660", Relay: "192.0.2.2:26662"}}, nil},
		{[]Anchor{{URL: "https://192.0.2.1:26660", Relay: "192.0.2.1:26662"}, {URL: "https://192.0.2.2:26660"}, {URL: "https://192.0.2.3:26660", Relay: "192.0.2.3:26662"}}, nil},
		{[]Anchor{{URL: "https://192.0.2.1:26660", Relay: "192.0.2.1:26662"}, {URL: "https://192.0.2.2:26660", Relay: "192.0.2.2:3478"}}, ErrRelayPort},
		{[]Anchor{{URL: "https://192.0.2.1:26660"}, {URL: "https://192.0.2.2:26660", Relay: "192.0.2.2:26662"}, {URL: "https://192.0.2.3:26660", Relay: "192.0.2.3:3478"}}, ErrRelayPort},
	} {
		if _, err := CheckAnchors(c.as); !errors.Is(err, c.err) || c.err == nil && err != nil {
			t.Errorf("%+v: %v", c.as, err)
		}
	}
}

package genesis

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func rootKey(t *testing.T) Key {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	root, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return KeyOf(root)
}

func addressedGenesis(t *testing.T, version uint64, endpoints ...string) *Genesis {
	g := &Genesis{ChainID: "x", Time: 1, AppVersion: version, Params: params.Default(), Threshold: 1, RootKeys: []Key{rootKey(t)}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	for i, e := range endpoints {
		v := strings.Repeat("0", 62) + string("0123456789"[i]) + "1"
		g.Anchors = append(g.Anchors, Anchor{Validator: v, Freshness: fresh(t), Endpoint: e})
	}
	return g
}

func TestGenesisEndpoints(t *testing.T) {
	const a, b = "203.0.113.7:26668/26666/" + "0102030405060708090a0b0c0d0e0f1011121314", "[2001:db8::7]:26668/26666/" + "1102030405060708090a0b0c0d0e0f1011121314"
	cases := []struct {
		name      string
		version   uint64
		endpoints []string
		ok        bool
	}{
		{"rules 1 with endpoints", 1, []string{a, b}, true},
		{"rules 0 without", 0, []string{"", ""}, true},
		{"rules 1 without one", 1, []string{a, ""}, false},
		{"rules 0 with one", 0, []string{a, ""}, false},
		{"not canonical: upper-case node ID", 1, []string{"203.0.113.7:26668/26666/" + "0102030405060708090A0B0C0D0E0F1011121314"}, false},
		{"not canonical: long IPv6", 1, []string{"[2001:0db8::7]:26668/26666/" + "1102030405060708090a0b0c0d0e0f1011121314"}, false},
		{"not an endpoint", 1, []string{"203.0.113.7:26668"}, false},
		{"IPv4 inside IPv6", 1, []string{"[::ffff:203.0.113.7]:26668/26666/" + "0102030405060708090a0b0c0d0e0f1011121314"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := addressedGenesis(t, c.version, c.endpoints...)
			s, err := g.State()
			if (err == nil) != c.ok {
				t.Fatalf("State: %v, want ok %v", err, c.ok)
			}
			if !c.ok {
				return
			}
			b, err := Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			back, err := Parse(b)
			if err != nil || !reflect.DeepEqual(back, *g) || back.AppVersion != c.version {
				t.Fatalf("the genesis parses back as %+v: %v", back, err)
			}
			again, err := Marshal(&back)
			if err != nil || !bytes.Equal(b, again) {
				t.Fatalf("the genesis does not round-trip: %v", err)
			}
			if s.Control().AppVersion != c.version {
				t.Fatalf("app version %d", s.Control().AppVersion)
			}
			for i, an := range s.Control().Anchors {
				if (an.Endpoint.Port != 0) != (c.endpoints[i] != "") || an.Endpoint.Port != 0 && an.Endpoint.String() != c.endpoints[i] {
					t.Fatalf("anchor %d endpoint %s, want %q", i, an.Endpoint.String(), c.endpoints[i])
				}
			}
		})
	}
}

func TestGenesisWithoutEndpointsKeepsItsBytes(t *testing.T) {
	b, err := Marshal(addressedGenesis(t, 0, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("app_version")) || bytes.Contains(b, []byte("endpoint")) {
		t.Fatalf("a genesis at rules 0 without endpoints writes new fields:\n%s", b)
	}
}

func TestAnchorOfRoundTrips(t *testing.T) {
	g := addressedGenesis(t, 1, "203.0.113.7:26668/26666/"+"0102030405060708090a0b0c0d0e0f1011121314")
	a, err := g.Anchors[0].Op()
	if err != nil {
		t.Fatal(err)
	}
	if back := AnchorOf(a); back != g.Anchors[0] || !back.Same(g.Anchors[0]) {
		t.Fatalf("AnchorOf: %+v, want %+v", back, g.Anchors[0])
	}
	other := g.Anchors[0]
	other.Endpoint = ""
	if !other.Same(g.Anchors[0]) {
		t.Fatal("Same compares the endpoint")
	}
}

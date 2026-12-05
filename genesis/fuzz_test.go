package genesis

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func seedKey(f *testing.F, alg sig.Alg, seed string) Key {
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(alg, s[:])
	if err != nil {
		f.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		f.Fatal(err)
	}
	return KeyOf(o)
}

func FuzzParse(f *testing.F) {
	g := Genesis{ChainID: "writ-x", Time: 1, AppVersion: 1, Params: params.Default(), Threshold: 1,
		RootKeys: []Key{seedKey(f, sig.Ed25519, "root")},
		Anchors: []Anchor{{Validator: validator, Freshness: seedKey(f, sig.Ed25519, "anchor"), Endpoint: "203.0.113.7:26668/26666/0102030405060708090a0b0c0d0e0f1011121314"},
			{Validator: "02" + validator[2:], Freshness: seedKey(f, sig.P256, "other"), Endpoint: "[2001:db8::7]:26668/26666/1102030405060708090a0b0c0d0e0f1011121314"}}}
	if _, err := g.State(); err != nil {
		f.Fatal(err)
	}
	b, err := Marshal(&g)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte(`{"chain_id": "x", "time": 1, "unknown": 1}`))
	f.Add([]byte(`{"chain_id": "x", "params": {"NetworkName": "Writ"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil {
			return
		}
		g.State()
		for _, a := range g.Anchors {
			a.Op()
		}
		out, err := Marshal(&g)
		if err != nil {
			if g.Params.Validate() == nil {
				t.Fatalf("a valid genesis does not marshal: %v", err)
			}
			return
		}
		back, err := Parse(out)
		if err != nil || !reflect.DeepEqual(back, g) {
			t.Fatalf("round trip: %v\n%s", err, out)
		}
		if again, err := Marshal(&back); err != nil || string(again) != string(out) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

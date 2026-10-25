package genesis

import (
	"crypto/rand"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func TestGenesisRejects(t *testing.T) {
	for _, body := range []string{
		`{"chain_id": "x", "time": 1, "unknown": 1}`,
		`{"chain_id": "x", "time": 1} {}`,
		`{"chain_id": "x", "time": 1}}`,
		`not json`,
	} {
		if _, err := Parse([]byte(body)); err != ErrInvalid {
			t.Fatalf("%s: got %v", body, err)
		}
	}
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	root, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	good := KeyOf(root)
	if _, err := (&Genesis{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{good},
		Anchors: []Anchor{{Validator: validator, Freshness: fresh(t)}}}).State(); err != nil {
		t.Fatalf("a valid genesis: %v", err)
	}
	for _, g := range []Genesis{
		{ChainID: "x", Time: 0, Params: params.Default(), Threshold: 1, RootKeys: []Key{good}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "rsa", Public: good.Public}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "ed25519", Public: "zz"}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "ed25519", Public: "0100000000000000000000000000000000000000000000000000000000000000"}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 2, RootKeys: []Key{good}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{good},
			Anchors: []Anchor{{Validator: validator, Freshness: fresh(t)}, {Validator: validator, Freshness: fresh(t)}}},
	} {
		if _, err := g.State(); err == nil {
			t.Fatalf("%+v: accepted", g)
		}
	}
}

const validator = "0100000000000000000000000000000000000000000000000000000000000000"

func fresh(t *testing.T) Key {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return KeyOf(o)
}

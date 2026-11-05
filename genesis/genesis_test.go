package genesis

import (
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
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

func TestNetworkPrefixRequired(t *testing.T) {
	g := Genesis{ChainID: "writ-x", Time: 1, Params: params.Default(), Threshold: 1}
	b, err := Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	ps := doc["params"].(map[string]any)
	if ps["NetworkPrefix"] != "fd00::/48" {
		t.Fatalf("params: %v", ps)
	}
	delete(ps, "NetworkPrefix")
	without, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := Parse(without); err == nil && parsed.Params.Validate() == nil {
		t.Fatal("a genesis without a network prefix was accepted")
	}
	if back, err := Parse(b); err != nil || back.Params.NetworkPrefix != params.Default().NetworkPrefix {
		t.Fatalf("a genesis with the prefix: %v", err)
	}
}

func TestNetworkNameRequired(t *testing.T) {
	g := Genesis{ChainID: "writ-x", Time: 1, Params: params.Default(), Threshold: 1}
	b, err := Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	ps := doc["params"].(map[string]any)
	if ps["NetworkName"] != "writ" {
		t.Fatalf("params: %v", ps)
	}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"no network name", func(ps map[string]any) { delete(ps, "NetworkName") }},
		{"an upper-case name", func(ps map[string]any) { ps["NetworkName"] = "Writ" }},
		{"a dotted name", func(ps map[string]any) { ps["NetworkName"] = "a.b" }},
		{"an empty name", func(ps map[string]any) { ps["NetworkName"] = "" }},
		{"a name of 64 bytes", func(ps map[string]any) { ps["NetworkName"] = strings.Repeat("a", 64) }},
	} {
		var d map[string]any
		json.Unmarshal(b, &d)
		c.edit(d["params"].(map[string]any))
		bad, _ := json.Marshal(d)
		if parsed, err := Parse(bad); err == nil && parsed.Params.Validate() == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if back, err := Parse(b); err != nil || back.Params.NetworkName != params.Default().NetworkName {
		t.Fatalf("a genesis with the name: %v", err)
	}
}

func TestMarshalWritesEveryParam(t *testing.T) {
	p := params.Params{Limits: op.Limits{MaxList: 7, MaxPathDepth: 3}, NotAfterWindow: 11, OrphanWindow: 13, Quarantine: 17,
		DailyOps: 19, InviteMaxExpiry: 23, NodeLifetimeMax: 29, MaxGuards: 0, NetworkPrefix: params.ULA{0xfd, 1, 2, 3, 4, 5},
		NetworkName: params.MustLabel("other")}
	def := params.Default()
	pv, dv := reflect.ValueOf(p), reflect.ValueOf(def)
	for i := range pv.NumField() {
		if reflect.DeepEqual(pv.Field(i).Interface(), dv.Field(i).Interface()) {
			t.Fatalf("field %s equals its default; the test would not see it dropped", pv.Type().Field(i).Name)
		}
	}
	g := Genesis{ChainID: "writ-params", Time: 1, Params: p, RootKeys: []Key{fresh(t)}, Threshold: 1,
		Anchors: []Anchor{{Validator: strings.Repeat("01", 32), Freshness: fresh(t)}}}
	b, err := Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.Params) != pv.NumField() {
		t.Fatalf("genesis writes %d of %d parameters", len(raw.Params), pv.NumField())
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if back.Params != p {
		t.Fatalf("parameters do not survive the genesis document: %+v", back.Params)
	}
}

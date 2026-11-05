package regenfile

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
)

func key(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

type chain struct {
	root   sig.PrivateKey
	file   snapshot.File
	record *regen.Record
}

func newChain(t *testing.T) *chain {
	t.Helper()
	c := &chain{root: key(t, "root")}
	fresh := key(t, "fresh")
	a := op.Anchor{Validator: op.ValidatorKey{1}, Freshness: pub(&fresh)}
	g := genesis.Genesis{ChainID: "writ-old", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(&c.root))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(a.Validator[:]), Freshness: genesis.KeyOf(a.Freshness)}}}
	s, err := g.State()
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	var tk snapshot.Taker
	c.file = tk.File(s, 42, 1_800_000_500, 2, 1<<20)
	as, err := op.NewAnchors(a)
	if err != nil {
		t.Fatal(err)
	}
	c.record = &regen.Record{Number: 1, ChainID: []byte("writ-new"), Anchors: as, Height: 42, AppHash: s.AppHash(), GenesisTime: c.file.Time}
	if err := c.record.Sign(&c.root, 0, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *chain) genesis(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(Genesis{Record: c.record.Append(nil), State: c.file.Append(nil)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExport(t *testing.T) {
	c := newChain(t)
	e := &Export{HeaderHash: [32]byte{3}, File: c.file}
	b := e.Append(nil)
	back, err := DecodeExport(b)
	if err != nil || string(back.Append(nil)) != string(b) || back.HeaderHash != e.HeaderHash || back.File.Height != 42 {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range [][]byte{b[:len(b)-1], append(append([]byte(nil), b...), 0), nil} {
		if _, err := DecodeExport(bad); err == nil {
			t.Fatal("damaged export decoded")
		}
	}
	wrong := append([]byte(nil), b...)
	wrong[1] = 2
	if _, err := DecodeExport(wrong); !errors.Is(err, ErrExport) {
		t.Fatalf("another version: %v", err)
	}
}

func TestOpen(t *testing.T) {
	c := newChain(t)
	g, ok := ParseGenesis(c.genesis(t))
	if !ok {
		t.Fatal("not a Regenesis genesis")
	}
	r, s, at, err := g.Open()
	if err != nil || r.Number != 1 || string(s.Control().ChainID) != "writ-new" || at != c.file.Time {
		t.Fatalf("open: %v", err)
	}
	c.record.Height = 43
	c.record.RootSigs = nil
	if err := c.record.Sign(&c.root, 0, rand.Reader); err != nil {
		t.Fatal(err)
	}
	g, _ = ParseGenesis(c.genesis(t))
	if _, _, _, err := g.Open(); !errors.Is(err, ErrGenesis) {
		t.Fatalf("another height: %v", err)
	}
	c = newChain(t)
	c.record.RootSigs = nil
	g, _ = ParseGenesis(c.genesis(t))
	if _, _, _, err := g.Open(); !errors.Is(err, regen.ErrSignature) {
		t.Fatalf("unsigned: %v", err)
	}
}

func TestParseGenesis(t *testing.T) {
	c := newChain(t)
	good := c.genesis(t)
	for _, tc := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"a record and a state", good, true},
		{"an ordinary genesis", []byte(`{"chain_id":"x"}`), false},
		{"no state", []byte(`{"regenesis":"AQ=="}`), false},
		{"no record", []byte(`{"state":"AQ=="}`), false},
		{"an extra field", []byte(`{"regenesis":"AQ==","state":"AQ==","x":1}`), false},
		{"trailing data", append(append([]byte(nil), good...), []byte(`{}`)...), false},
		{"empty", nil, false},
	} {
		if _, ok := ParseGenesis(tc.b); ok != tc.ok {
			t.Errorf("%s: got %v, want %v", tc.name, ok, tc.ok)
		}
	}
}

func FuzzDecodeExport(f *testing.F) {
	f.Add((&Export{HeaderHash: [32]byte{1}}).Append(nil))
	f.Add([]byte{0x83, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		if e, err := DecodeExport(b); err == nil && string(e.Append(nil)) != string(b) {
			t.Fatal("not canonical")
		}
	})
}

func FuzzParseGenesis(f *testing.F) {
	f.Add([]byte(`{"regenesis":"AQ==","state":"AQ=="}`))
	f.Add([]byte(`{"chain_id":"x"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, ok := ParseGenesis(b)
		if !ok {
			return
		}
		if len(g.Record) == 0 || len(g.State) == 0 {
			t.Fatal("an empty part accepted")
		}
		g.Open()
	})
}

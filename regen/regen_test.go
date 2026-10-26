package regen

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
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

type net struct {
	roots   []sig.PrivateKey
	fresh   []sig.PrivateKey
	g       genesis.Genesis
	s       *state.State
	limits  op.Limits
	timeH   uint64
	anchors []op.Anchor
}

func newNet(t *testing.T, roots, threshold int) *net {
	t.Helper()
	n := &net{g: genesis.Genesis{ChainID: "writ-old", Time: 1_800_000_000, Params: params.Default(), Threshold: uint8(threshold)}, timeH: 1_800_000_500}
	for i := range roots {
		k := key(t, "root"+string(rune('a'+i)))
		n.roots = append(n.roots, k)
		n.g.RootKeys = append(n.g.RootKeys, genesis.KeyOf(pub(&k)))
	}
	for i := range 4 {
		k := key(t, "fresh"+string(rune('a'+i)))
		n.fresh = append(n.fresh, k)
		a := op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: pub(&k)}
		n.anchors = append(n.anchors, a)
		n.g.Anchors = append(n.g.Anchors, genesis.Anchor{Validator: hex.EncodeToString(a.Validator[:]), Freshness: genesis.KeyOf(a.Freshness)})
	}
	s, err := n.g.State()
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	n.s, n.limits = s, s.Params().Limits
	return n
}

func (n *net) record(t *testing.T, anchors ...op.Anchor) *Record {
	t.Helper()
	as, err := op.NewAnchors(anchors...)
	if err != nil {
		t.Fatal(err)
	}
	return &Record{Number: 1, ChainID: []byte("writ-new"), Anchors: as, Height: 42, HeaderHash: [32]byte{7},
		AppHash: n.s.AppHash(), GenesisTime: n.timeH}
}

func TestRecordAccepted(t *testing.T) {
	n := newNet(t, 3, 2)
	nk := key(t, "new anchor")
	r := n.record(t, n.anchors[0], n.anchors[1], op.Anchor{Validator: op.ValidatorKey{9}, Freshness: pub(&nk)})
	for _, i := range []uint8{2, 0} {
		if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	back, err := Decode(r.Append(nil), &n.limits)
	if err != nil || string(back.Append(nil)) != string(r.Append(nil)) || back.RootSigs[0].Index != 0 {
		t.Fatalf("round trip: %v", err)
	}
	if err := back.Verify(n.s, n.timeH); err != nil {
		t.Fatal(err)
	}
	before := n.s.AppHash()
	after := back.Apply(n.s)
	c := n.s.Control()
	if after == before || string(c.ChainID) != "writ-new" || c.Regenesis != 1 || len(c.Anchors) != 3 || c.Anchors[2].Validator != (op.ValidatorKey{9}) {
		t.Fatalf("applied: %+v", c)
	}
	if err := back.Verify(n.s, n.timeH); !errors.Is(err, ErrNumber) {
		t.Fatalf("the same record again: %v", err)
	}
}

func TestRecordRefused(t *testing.T) {
	stranger := key(t, "stranger")
	for _, c := range []struct {
		name string
		edit func(n *net, r *Record) *Record
		sign []int
		want error
	}{
		{"number", func(n *net, r *Record) *Record { r.Number = 2; return r }, []int{0, 1}, ErrNumber},
		{"app hash", func(n *net, r *Record) *Record { r.AppHash[0] ^= 1; return r }, []int{0, 1}, ErrAppHash},
		{"same chain id", func(n *net, r *Record) *Record { r.ChainID = []byte("writ-old"); return r }, []int{0, 1}, ErrChainID},
		{"empty chain id", func(n *net, r *Record) *Record { r.ChainID = nil; return r }, []int{0, 1}, ErrChainID},
		{"early genesis", func(n *net, r *Record) *Record { r.GenesisTime = n.timeH - 1; return r }, []int{0, 1}, ErrTime},
		{"no anchors", func(n *net, r *Record) *Record { return n.record(t) }, []int{0, 1}, ErrAnchors},
		{"root key as freshness key", func(n *net, r *Record) *Record {
			return n.record(t, op.Anchor{Validator: op.ValidatorKey{8}, Freshness: pub(&n.roots[0])})
		}, []int{0, 1}, ErrAnchors},
		{"anchor key on another validator", func(n *net, r *Record) *Record {
			return n.record(t, op.Anchor{Validator: op.ValidatorKey{8}, Freshness: n.anchors[0].Freshness})
		}, []int{0, 1}, ErrAnchors},
		{"one validator twice", func(n *net, r *Record) *Record {
			return n.record(t, n.anchors[0], op.Anchor{Validator: n.anchors[0].Validator, Freshness: pub(&stranger)})
		}, []int{0, 1}, ErrAnchors},
		{"below threshold", func(n *net, r *Record) *Record { return r }, []int{0}, ErrSignature},
		{"stranger", func(n *net, r *Record) *Record { return r }, []int{0, -1}, ErrSignature},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t, 3, 2)
			r := c.edit(n, n.record(t, n.anchors[0], n.anchors[1]))
			for i, k := range c.sign {
				signer := &stranger
				if k >= 0 {
					signer = &n.roots[k]
				}
				if err := r.Sign(signer, uint8(max(k, i)), rand.Reader); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Verify(n.s, n.timeH); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestDecodeRefuses(t *testing.T) {
	n := newNet(t, 2, 2)
	r := n.record(t, n.anchors[0])
	r.Sign(&n.roots[1], 1, rand.Reader)
	r.Sign(&n.roots[0], 0, rand.Reader)
	b := r.Append(nil)
	for _, bad := range [][]byte{b[:len(b)-1], append(b, 0)} {
		if _, err := Decode(bad, &n.limits); err == nil {
			t.Fatal("damaged record decoded")
		}
	}
}

func FuzzDecode(f *testing.F) {
	lim := params.Default().Limits
	f.Add((&Record{ChainID: []byte("x")}).Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := Decode(b, &lim); err == nil && string(r.Append(nil)) != string(b) {
			t.Fatal("not canonical")
		}
	})
}

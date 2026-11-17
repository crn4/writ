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

func TestVerifyRootKeys(t *testing.T) {
	n := newNet(t, 3, 2)
	stranger := key(t, "stranger")
	keys := []op.PubKey{pub(&n.roots[0]), pub(&n.roots[1]), pub(&n.roots[2])}
	twice := []op.PubKey{keys[0], keys[0], keys[1]}
	sign := func(t *testing.T, r *Record, by []*sig.PrivateKey, at []uint8) {
		for i, k := range by {
			if err := r.Sign(k, at[i], rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name      string
		keys      []op.PubKey
		threshold uint8
		by        []*sig.PrivateKey
		at        []uint8
		dup       bool
		want      error
	}{
		{"a valid set", keys, 2, []*sig.PrivateKey{&n.roots[0], &n.roots[2]}, []uint8{0, 2}, false, nil},
		{"all keys", keys, 3, []*sig.PrivateKey{&n.roots[0], &n.roots[1], &n.roots[2]}, []uint8{0, 1, 2}, false, nil},
		{"below threshold", keys, 2, []*sig.PrivateKey{&n.roots[1]}, []uint8{1}, false, ErrSignature},
		{"wrong key", keys, 2, []*sig.PrivateKey{&n.roots[0], &stranger}, []uint8{0, 1}, false, ErrSignature},
		{"a key at another index", keys, 2, []*sig.PrivateKey{&n.roots[0], &n.roots[2]}, []uint8{0, 1}, false, ErrSignature},
		{"an index outside the set", keys, 2, []*sig.PrivateKey{&n.roots[0], &n.roots[1]}, []uint8{0, 7}, false, ErrSignature},
		{"one key listed twice", twice, 2, []*sig.PrivateKey{&n.roots[0], &n.roots[0]}, []uint8{0, 1}, false, ErrSignature},
		{"one key listed twice with another", twice, 2, []*sig.PrivateKey{&n.roots[0], &n.roots[1]}, []uint8{1, 2}, false, nil},
		{"one signer twice", keys, 2, []*sig.PrivateKey{&n.roots[0]}, []uint8{0}, true, ErrSignature},
		{"zero threshold", keys, 0, nil, nil, false, ErrSignature},
		{"no keys", nil, 1, []*sig.PrivateKey{&n.roots[0]}, []uint8{0}, false, ErrSignature},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := n.record(t, n.anchors[0])
			sign(t, r, c.by, c.at)
			if c.dup {
				r.RootSigs = append(r.RootSigs, r.RootSigs[0])
			}
			if err := r.VerifyRootKeys(c.keys, c.threshold); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestVerifyRootKeysAsState(t *testing.T) {
	n := newNet(t, 3, 2)
	roots, threshold := n.s.Root()
	keys := make([]op.PubKey, len(roots))
	for i, k := range roots {
		key := n.s.Key(k)
		keys[i] = op.PubKey{Alg: key.Alg, Bytes: append([]byte(nil), key.Raw()...)}
	}
	for _, signers := range [][]uint8{{}, {0}, {1}, {0, 1}, {0, 2}, {1, 2}, {0, 1, 2}} {
		r := n.record(t, n.anchors[0])
		for _, i := range signers {
			if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		if a, b := r.VerifyRoot(n.s), r.VerifyRootKeys(keys, threshold); a != b {
			t.Fatalf("signers %v: state %v, keys %v", signers, a, b)
		}
	}
}

func TestAnchorsValid(t *testing.T) {
	n := newNet(t, 3, 2)
	nk, stranger := key(t, "new anchor"), key(t, "stranger")
	current := make([]Anchor, len(n.anchors))
	for i, a := range n.anchors {
		current[i] = Anchor{Validator: a.Validator, Freshness: a.Freshness.ID()}
	}
	known := func(ids ...op.KeyID) func(op.KeyID) bool {
		return func(id op.KeyID) bool {
			for _, k := range ids {
				if k == id {
					return true
				}
			}
			return false
		}
	}
	all := known(current[0].Freshness, current[1].Freshness, current[2].Freshness, current[3].Freshness, pub(&n.roots[0]).ID())
	for _, c := range []struct {
		name    string
		anchors []op.Anchor
		current []Anchor
		known   func(op.KeyID) bool
		want    error
	}{
		{"kept and new", []op.Anchor{n.anchors[0], {Validator: op.ValidatorKey{9}, Freshness: pub(&nk)}}, current, all, nil},
		{"none", nil, current, all, ErrAnchors},
		{"a known key not an anchor", []op.Anchor{{Validator: op.ValidatorKey{8}, Freshness: pub(&n.roots[0])}}, current, all, ErrAnchors},
		{"an anchor key on another validator", []op.Anchor{{Validator: op.ValidatorKey{8}, Freshness: n.anchors[0].Freshness}}, current, all, ErrAnchors},
		{"one validator twice", []op.Anchor{n.anchors[0], {Validator: n.anchors[0].Validator, Freshness: pub(&stranger)}}, current, all, ErrAnchors},
		{"one key twice", []op.Anchor{{Validator: op.ValidatorKey{8}, Freshness: pub(&nk)}, {Validator: op.ValidatorKey{9}, Freshness: pub(&nk)}}, current, all, ErrAnchors},
		{"an anchor of a passed set", []op.Anchor{n.anchors[0]}, current[1:], all, ErrAnchors},
		{"unknown keys need no anchor", []op.Anchor{{Validator: op.ValidatorKey{8}, Freshness: n.anchors[0].Freshness}}, nil, known(), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := n.record(t, c.anchors...)
			if err := r.AnchorsValid(c.current, c.known, params.Default().NetworkPrefix); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	long := make([]byte, op.MaxChainID+1)
	for _, c := range []struct {
		name        string
		number      uint64
		chainID     []byte
		genesisTime uint64
		want        error
	}{
		{"the next record", 3, []byte("writ-new"), 100, nil},
		{"genesis at the time of H", 3, []byte("writ-new"), 50, nil},
		{"the longest chain id", 3, long[:op.MaxChainID], 100, nil},
		{"the same number", 2, []byte("writ-new"), 100, ErrNumber},
		{"a skipped number", 4, []byte("writ-new"), 100, ErrNumber},
		{"an empty chain id", 3, nil, 100, ErrChainID},
		{"a chain id too long", 3, long, 100, ErrChainID},
		{"an unchanged chain id", 3, []byte("writ-old"), 100, ErrChainID},
		{"genesis before H", 3, []byte("writ-new"), 49, ErrTime},
		{"the number before the chain id", 4, []byte("writ-old"), 49, ErrNumber},
		{"the chain id before the time", 3, nil, 49, ErrChainID},
	} {
		r := &Record{Number: c.number, ChainID: c.chainID, GenesisTime: c.genesisTime}
		if err := r.Check(2, []byte("writ-old"), 50); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestVerifyOrder(t *testing.T) {
	n := newNet(t, 3, 2)
	for _, c := range []struct {
		name string
		edit func(r *Record)
		want error
	}{
		{"number before app hash", func(r *Record) { r.Number, r.AppHash[0] = 2, r.AppHash[0]^1 }, ErrNumber},
		{"app hash before chain id", func(r *Record) { r.ChainID, r.AppHash[0] = nil, r.AppHash[0]^1 }, ErrAppHash},
		{"app hash before time", func(r *Record) { r.GenesisTime, r.AppHash[0] = 0, r.AppHash[0]^1 }, ErrAppHash},
	} {
		r := n.record(t, n.anchors[0])
		c.edit(r)
		if err := r.Verify(n.s, n.timeH); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestAnchorsKnownBeforeH(t *testing.T) {
	n := newNet(t, 3, 2)
	nk := key(t, "new anchor")
	fresh := pub(&nk)
	r := n.record(t, n.anchors[0], op.Anchor{Validator: op.ValidatorKey{9}, Freshness: fresh})
	current := []Anchor{{Validator: n.anchors[0].Validator, Freshness: n.anchors[0].Freshness.ID()}}
	atH := func(id op.KeyID) bool { return id == current[0].Freshness }
	if err := r.AnchorsValid(current, atH, params.Default().NetworkPrefix); err != nil {
		t.Fatalf("a fresh key unknown at H_r: %v", err)
	}
	later := func(id op.KeyID) bool { return atH(id) || id == fresh.ID() }
	if err := r.AnchorsValid(current, later, params.Default().NetworkPrefix); !errors.Is(err, ErrAnchors) {
		t.Fatalf("a key introduced after H_r counted as known: %v", err)
	}
}

func TestRegenesisKeepsRulesVersion(t *testing.T) {
	for _, c := range []struct {
		name    string
		at      uint64
		version uint64
		want    error
		later   uint64
	}{
		{"pending at H, same rules", 1_800_000_501, 0, nil, 0},
		{"pending at H, the next rules", 1_800_000_501, 1, ErrVersion, 0},
		{"took effect at H, new rules", 1_800_000_500, 1, nil, 0},
		{"took effect at H, back to the old rules", 1_800_000_500, 0, ErrVersion, 0},
		{"took effect at H, rules beyond", 1_800_000_500, 2, ErrVersion, 0},
		{"pending at H, past T at the new genesis, same rules", 1_800_000_501, 0, nil, 100},
		{"pending at H, past T at the new genesis, the next rules", 1_800_000_501, 1, ErrVersion, 100},
	} {
		n := newNet(t, 3, 2)
		n.s.SetUpgrade(n.g.Time, 1, c.at)
		n.s.Commit()
		r := n.record(t, n.anchors...)
		r.AppVersion = c.version
		r.GenesisTime += c.later
		for _, i := range []uint8{0, 1} {
			if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Verify(n.s, n.timeH); !errors.Is(err, c.want) && err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.want != nil {
			continue
		}
		r.Apply(n.s)
		if ctl := n.s.Control(); ctl.AppVersion != c.version || ctl.At != 0 || n.s.Version(c.at+1000) != c.version {
			t.Fatalf("%s: after Regenesis %+v", c.name, ctl)
		}
	}
}

func TestRecordRefusesAnchorAddressesUnderRules0(t *testing.T) {
	n := newNet(t, 3, 2)
	nk := key(t, "addressed anchor under rules 0")
	a := op.Anchor{Validator: op.ValidatorKey{9}, Freshness: pub(&nk), HasEndpoint: true,
		Endpoint: ep(7)}
	r := n.record(t, n.anchors[0], a)
	for _, i := range []uint8{0, 1} {
		if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Verify(n.s, n.timeH); !errors.Is(err, ErrAnchors) {
		t.Fatalf("an anchor with an address: %v", err)
	}
}

func TestRecordAnchorAddressesUnderRules1(t *testing.T) {
	nk, nk2 := key(t, "addressed anchor"), key(t, "second addressed anchor")
	fresh := func(k *sig.PrivateKey, v byte, e op.Endpoint) op.Anchor {
		return op.Anchor{Validator: op.ValidatorKey{v}, Freshness: pub(k), HasEndpoint: true, Endpoint: e}
	}
	for _, c := range []struct {
		name string
		add  func(n *net) []op.Anchor
		want error
	}{
		{"a new anchor with an address", func(n *net) []op.Anchor { return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7))} }, nil},
		{"a kept anchor gains an address", func(n *net) []op.Anchor {
			a := n.anchors[0]
			a.HasEndpoint, a.Endpoint = true, ep(7)
			return []op.Anchor{a, n.anchors[1]}
		}, ErrAnchors},
		{"a loopback address", func(n *net) []op.Anchor {
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, op.Endpoint{Addr: op.Address{Addr: [16]byte{127, 0, 0, 1}, Size: 4}, Port: 1, P2PPort: 2, NodeID: [20]byte{1}})}
		}, ErrAnchors},
		{"two anchors at one address", func(n *net) []op.Anchor {
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7)), fresh(&nk2, 10, ep(7))}
		}, ErrAnchors},
		{"two anchors with one node ID", func(n *net) []op.Anchor {
			b := ep(8)
			b.NodeID = ep(7).NodeID
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7)), fresh(&nk2, 10, b)}
		}, ErrAnchors},
		{"a service port that is another anchor's p2p port", func(n *net) []op.Anchor {
			b := ep(7)
			b.Port, b.P2PPort, b.NodeID[0] = b.P2PPort, b.P2PPort+1, 0xee
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7)), fresh(&nk2, 10, b)}
		}, ErrAnchors},
		{"two anchors at one IP with four different ports", func(n *net) []op.Anchor {
			b := ep(7)
			b.Port, b.P2PPort, b.NodeID[0] = 443, 444, 0xee
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7)), fresh(&nk2, 10, b)}
		}, ErrAnchors},
		{"two anchors at two IPs with the same ports", func(n *net) []op.Anchor {
			return []op.Anchor{n.anchors[0], fresh(&nk, 9, ep(7)), fresh(&nk2, 10, ep(8))}
		}, nil},
	} {
		n := newNet(t, 3, 2)
		n.s.SetUpgrade(n.g.Time, 1, n.timeH)
		n.s.Commit()
		r := n.record(t, c.add(n)...)
		r.AppVersion = 1
		for _, i := range []uint8{0, 1} {
			if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Verify(n.s, n.timeH); !errors.Is(err, c.want) && err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.want != nil {
			continue
		}
		r.Apply(n.s)
		got := n.s.Control().Anchors
		if len(got) != r.Anchors.Len() || got[1].Endpoint != ep(7) || got[1].Since != 0 {
			t.Fatalf("%s: anchors after Regenesis %+v", c.name, got)
		}
	}
}

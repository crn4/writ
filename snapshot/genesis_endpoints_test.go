package snapshot

import (
	"errors"
	"strings"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func anchorEndpoint(i byte) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, i}, Size: 4}, Port: 26668, P2PPort: 26666, NodeID: [20]byte{i, 19: i}}
}

func newAddressedNet(t testing.TB) (*anchorNet, []op.Anchor) {
	t.Helper()
	an := &anchorNet{root: opgen.NewEd25519("anchors/root"), chainID: []byte("writ-anchors")}
	prm := params.Default()
	var anchors []op.Anchor
	for i := range 4 {
		anchors = append(anchors, op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: opgen.NewEd25519("anchors/f" + string(rune('a'+i))).Pub,
			HasEndpoint: true, Endpoint: anchorEndpoint(byte(i + 1))})
	}
	st, err := state.New(&state.Genesis{ChainID: an.chainID, AppVersion: 1, Params: prm, RootKeys: []op.PubKey{an.root.Pub}, Threshold: 1, Anchors: anchors})
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	an.st, an.chain = st, fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	an.in = &snapInput{doc: genesisDoc(t, an.chainID, prm, []op.PubKey{an.root.Pub}, 1, anchors), bounds: Bounds{Height: 1, Time: opgen.Start}}
	return an, anchors
}

func (an *anchorNet) change(t testing.TB, h, tm uint64, remove []op.ValidatorKey, add []op.Anchor, cosigners ...*opgen.Key) {
	t.Helper()
	an.counter++
	o := op.Op{ChainID: an.chainID, Counter: an.counter, NotAfter: tm + 60, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators(remove...)), Add: mustA(op.NewAnchors(add...))}
	tx := signRoot(t, an.root, &o, cosigners...)
	errs := []error{nil}
	if _, err := an.chain.Replay([][]byte{tx}, tm, errs); err != nil || errs[0] != nil {
		t.Fatalf("anchor set refused: %v %v", err, errs[0])
	}
	an.in.control = append(an.in.control, Entry{Height: h, Time: tm, Tx: tx})
	an.in.bounds = Bounds{Height: h, Time: tm}
}

func TestIndexAddressedGenesis(t *testing.T) {
	an, anchors := newAddressedNet(t)
	ix, err := buildIndex(t, an.st, an.in)
	if err != nil {
		t.Fatalf("a snapshot of a chain whose genesis starts at rules 1 with endpoints: %v", err)
	}
	for i, a := range ix.AnchorsAt(0) {
		if a.Endpoint != anchors[i].Endpoint || a.Since != 0 {
			t.Fatalf("genesis anchor %d: %+v", i, a)
		}
	}
	an.change(t, 2, opgen.Start+10, []op.ValidatorKey{anchors[3].Validator}, nil)
	fresh := opgen.NewEd25519("anchors/new")
	added := op.Anchor{Validator: op.ValidatorKey{9}, Freshness: fresh.Pub, HasEndpoint: true, Endpoint: anchorEndpoint(9)}
	an.change(t, 3, opgen.Start+20, nil, []op.Anchor{added}, fresh)
	ix, err = buildIndex(t, an.st, an.in)
	if err != nil {
		t.Fatalf("after removing a genesis anchor and adding one: %v", err)
	}
	if got := ix.AnchorsAt(1); len(got) != 3 {
		t.Fatalf("after the removal: %d anchors", len(got))
	}
	if got := ix.AnchorsAt(2); len(got) != 4 || got[3].Endpoint != added.Endpoint {
		t.Fatalf("after the addition: %+v", got)
	}
}

func TestIndexGenesisEndpointsBound(t *testing.T) {
	an, _ := newAddressedNet(t)
	g, err := genesis.Parse(an.in.doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		edit func(g *genesis.Genesis)
	}{
		{"another endpoint", func(g *genesis.Genesis) {
			g.Anchors[0].Endpoint = strings.Replace(g.Anchors[0].Endpoint, "26668/", "26669/", 1)
		}},
		{"another rules version", func(g *genesis.Genesis) {
			g.AppVersion = 2
		}},
		{"no endpoints and rules 0", func(g *genesis.Genesis) {
			g.AppVersion = 0
			for i := range g.Anchors {
				g.Anchors[i].Endpoint = ""
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			edited := g
			edited.Anchors = append([]genesis.Anchor(nil), g.Anchors...)
			c.edit(&edited)
			doc, err := genesis.Marshal(&edited)
			if err != nil {
				t.Fatal(err)
			}
			in := *an.in
			in.doc = doc
			if _, err := buildIndex(t, an.st, &in); !errors.Is(err, ErrControlEnd) {
				t.Fatalf("a genesis document unlike the snapshot's state: %v", err)
			}
		})
	}
	bad := g
	bad.Anchors = append([]genesis.Anchor(nil), g.Anchors...)
	bad.Anchors[1].Endpoint = bad.Anchors[0].Endpoint
	doc, err := genesis.Marshal(&bad)
	if err != nil {
		t.Fatal(err)
	}
	in := *an.in
	in.doc = doc
	if _, err := buildIndex(t, an.st, &in); !errors.Is(err, ErrGenesisDoc) {
		t.Fatalf("a genesis document with two anchors at one endpoint: %v", err)
	}
}

package rostertest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const ChainID = "writ-roster"

type Chain struct {
	G       genesis.Genesis
	root    sig.PrivateKey
	counter uint64
}

func Key(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func Pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func Validator(seed string) op.ValidatorKey {
	s := sha256.Sum256([]byte("validator " + seed))
	var v op.ValidatorKey
	copy(v[:], ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey))
	return v
}

func New(t testing.TB, genesisAnchors ...string) *Chain {
	t.Helper()
	c := &Chain{root: Key(t, "root")}
	c.G = genesis.Genesis{ChainID: ChainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(Pub(&c.root))}}
	for _, name := range genesisAnchors {
		f := Key(t, "freshness "+name)
		v := Validator(name)
		c.G.Anchors = append(c.G.Anchors, genesis.Anchor{Validator: hex.EncodeToString(v[:]), Freshness: genesis.KeyOf(Pub(&f))})
	}
	return c
}

func (c *Chain) Ledger(t testing.TB, dir string) *ledger.Ledger {
	t.Helper()
	if err := ledger.Init(dir, &c.G); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (c *Chain) apply(t testing.TB, l *ledger.Ledger, txs ...[]byte) {
	t.Helper()
	if err := l.ApplyAt(l.Height()+1, txs, l.Time()+1); err != nil {
		t.Fatal(err)
	}
}

func (c *Chain) sign(t testing.TB, l *ledger.Ledger, o *op.Op, signers ...*sig.PrivateKey) []byte {
	t.Helper()
	c.counter++
	o.ChainID, o.Counter, o.NotAfter = []byte(ChainID), c.counter, l.Time()+params.Day
	lim := l.State().Params().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&c.root, 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	for _, k := range signers {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func (c *Chain) Upgrade(t testing.TB, l *ledger.Ledger) {
	t.Helper()
	c.Schedule(t, l, 1, l.Time()+3)
	for l.State().Version(l.Time()) < 1 {
		c.apply(t, l)
	}
}

func (c *Chain) Schedule(t testing.TB, l *ledger.Ledger, version, at uint64) {
	t.Helper()
	o := op.Op{Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: version, At: at}
	c.apply(t, l, c.sign(t, l, &o))
}

func (c *Chain) EmptyAt(t testing.TB, l *ledger.Ledger, at uint64) {
	t.Helper()
	if err := l.ApplyAt(l.Height()+1, nil, at); err != nil {
		t.Fatal(err)
	}
}

func Endpoint(ap netip.AddrPort, node byte) op.Endpoint {
	e := op.Endpoint{Port: ap.Port(), P2PPort: ap.Port() + 1, NodeID: [20]byte{node, 1}}
	a := ap.Addr()
	if a.Is4() {
		b := a.As4()
		e.Addr.Size = 4
		copy(e.Addr.Addr[:], b[:])
	} else {
		e.Addr = op.Address{Addr: a.As16(), Size: 16}
	}
	return e
}

type Added struct {
	Name string
	At   netip.AddrPort
}

func (c *Chain) Change(t testing.TB, l *ledger.Ledger, remove []string, add ...Added) {
	t.Helper()
	var rm []op.ValidatorKey
	for _, name := range remove {
		rm = append(rm, Validator(name))
	}
	var ad []op.Anchor
	var signers []*sig.PrivateKey
	node := byte(len(l.State().Control().Anchors) + 10)
	for _, a := range add {
		f := Key(t, "freshness "+a.Name)
		node++
		ad, signers = append(ad, op.Anchor{Validator: Validator(a.Name), Freshness: Pub(&f), HasEndpoint: true, Endpoint: Endpoint(a.At, node)}), append(signers, &f)
	}
	rv, err := op.NewValidators(rm...)
	if err != nil {
		t.Fatal(err)
	}
	av, err := op.NewAnchors(ad...)
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rv, Add: av}
	before := len(l.State().Control().Anchors)
	c.apply(t, l, c.sign(t, l, &o, signers...))
	if len(l.State().Control().Anchors) != before-len(remove)+len(add) {
		t.Fatal("the anchor set change was refused")
	}
}

func (c *Chain) Pass(t testing.TB, l *ledger.Ledger, seconds uint64) {
	t.Helper()
	if err := l.Tick(l.Height()+1, l.Time()+seconds); err != nil {
		t.Fatal(err)
	}
}

func FreshnessID(t testing.TB, name string) op.KeyID {
	k := Key(t, "freshness "+name)
	return Pub(&k).ID()
}

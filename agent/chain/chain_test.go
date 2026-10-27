package chain

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func pub(seed string) op.PubKey {
	s := sha256.Sum256([]byte(seed))
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)}
}

type stepper struct {
	ok  bool
	err error
}

func (s *stepper) Step(context.Context) (bool, error) { return s.ok, s.err }

func TestStepPublishesAnchorKeys(t *testing.T) {
	dir := t.TempDir()
	g := genesis.Genesis{ChainID: "writ-test", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub("root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(make([]byte, 32)), Freshness: genesis.KeyOf(pub("fresh"))}}}
	if err := ledger.Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	s := &stepper{}
	c := &Chain{Ledger: l, Follower: s}
	if _, err := c.Keys(); !errors.Is(err, ErrKeys) {
		t.Fatalf("keys before any publish: %v", err)
	}
	c.keys.Store(&[]fresh.Anchor{})
	if _, err := c.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k, _ := c.Keys(); len(k) != 0 {
		t.Fatal("keys published without an applied block")
	}
	s.ok = true
	if _, err := c.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	k, err := c.Keys()
	if err != nil || len(k) != 1 || k[0].ID != pub("fresh").ID() {
		t.Fatalf("keys after an applied block: %v %v", k, err)
	}
	if c.pinned, err = anchortls.Pinned([]genesis.Key{genesis.KeyOf(pub("fresh")), genesis.KeyOf(pub("next"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k, _ := c.Keys(); len(k) != 2 || k[1].ID != pub("next").ID() {
		t.Fatalf("keys with pinned ones: %v", k)
	}
}

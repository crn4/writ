package anchor

import (
	"crypto/rand"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func TestSignersReuseOnlyTheSameKey(t *testing.T) {
	gen := func() sig.PublicKey {
		k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.Public()
	}
	root, other, fresh := gen(), gen(), gen()
	rootRaw := root.AppendBytes(nil)
	s, err := state.New(&state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(),
		RootKeys: []op.PubKey{{Alg: sig.Ed25519, Bytes: rootRaw}}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: op.PubKey{Alg: sig.Ed25519, Bytes: fresh.AppendBytes(nil)}}}})
	if err != nil {
		t.Fatal(err)
	}
	id := op.PubKey{Alg: sig.Ed25519, Bytes: rootRaw}.ID()
	for _, c := range []struct {
		name string
		old  []signer
	}{
		{"nothing known", nil},
		{"the same key", []signer{{id: id, key: root}}},
		{"another key under the root's id", []signer{{id: id, key: other}}},
	} {
		got := signersOf(s, c.old)
		if len(got) != 1 || got[0].id != id || string(got[0].key.AppendBytes(nil)) != string(rootRaw) {
			t.Errorf("%s: %d signers", c.name, len(got))
		}
	}
}

func TestSignersReuseAParsedP256Key(t *testing.T) {
	k, err := sig.GenerateKey(sig.P256, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := k.Public()
	raw := root.AppendBytes(nil)
	fresh, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	freshPub := fresh.Public()
	s, err := state.New(&state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(),
		RootKeys: []op.PubKey{{Alg: sig.P256, Bytes: raw}}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: op.PubKey{Alg: sig.Ed25519, Bytes: freshPub.AppendBytes(nil)}}}})
	if err != nil {
		t.Fatal(err)
	}
	old := signersOf(s, nil)
	if got := signersOf(s, old); len(got) != 1 || got[0].key != old[0].key {
		t.Fatal("the root's P-256 key was parsed again instead of reused")
	}
	first := buildDirectory(s, fold.NewChain(s, fold.Ed25519P256{}, 0), nil)
	if got := buildDirectory(s, fold.NewChain(s, fold.Ed25519P256{}, 0), first); len(got.signers) != 1 || got.signers[0].key != first.signers[0].key {
		t.Fatal("a new directory parsed the root's P-256 key again instead of taking it from the last one")
	}
}

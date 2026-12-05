package nodes

import (
	"crypto/rand"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func key(t *testing.T, alg sig.Alg) (op.KeyID, sig.PublicKey, []byte) {
	t.Helper()
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := k.Public()
	raw := pk.AppendBytes(nil)
	return op.PubKey{Alg: alg, Bytes: raw}.ID(), pk, raw
}

func TestParsedReusesOnlyTheSameKey(t *testing.T) {
	idA, pkA, rawA := key(t, sig.Ed25519)
	_, pkB, rawB := key(t, sig.Ed25519)
	idP, pkP, rawP := key(t, sig.P256)
	old := &Directory{ids: []Node{{ID: idA, Key: pkA}}, pools: []Pool{{ID: idP, Key: pkP}}}
	for _, c := range []struct {
		name string
		d    *Directory
		id   op.KeyID
		alg  sig.Alg
		raw  []byte
		want []byte
	}{
		{"no directory", nil, idA, sig.Ed25519, rawA, rawA},
		{"a node's key", old, idA, sig.Ed25519, rawA, rawA},
		{"a pool's key", old, idP, sig.P256, rawP, rawP},
		{"another key under a node's id", old, idA, sig.Ed25519, rawB, rawB},
		{"another key under a pool's id", old, idP, sig.Ed25519, rawB, rawB},
	} {
		got, ok := c.d.parsed(&c.id, c.alg, c.raw)
		if !ok || got.Alg() != c.alg || string(got.AppendBytes(nil)) != string(c.want) {
			t.Errorf("%s: %v %x", c.name, ok, got.AppendBytes(nil))
		}
	}
	if got, ok := old.parsed(&idP, sig.P256, rawP); !ok || got != pkP {
		t.Error("a pool's P-256 key was parsed again instead of reused")
	}
	if _, ok := (*Directory)(nil).parsed(&idP, sig.P256, append(rawP[:len(rawP):len(rawP)], 0)); ok {
		t.Error("a key one byte too long was taken")
	}
	if _, ok := old.parsed(&idA, sig.Ed25519, rawA[:5]); ok {
		t.Error("a malformed key under a node's id was taken")
	}
	if SameKey(&pkB, sig.P256, rawB) {
		t.Error("a key matched under another algorithm")
	}
}

func TestLookupFindsEveryID(t *testing.T) {
	d := &Directory{}
	for i := range 7 {
		id := op.KeyID{byte(2 * i)}
		d.ids = append(d.ids, Node{ID: id})
		d.pools = append(d.pools, Pool{ID: id})
	}
	for i := range 15 {
		id := op.KeyID{byte(i)}
		n, nodeOK := d.Lookup(&id)
		p, poolOK := d.Pool(&id)
		want := i%2 == 0 && i < 14
		if nodeOK != want || poolOK != want || want && (n.ID != id || p.ID != id) {
			t.Errorf("id %d: node %v, pool %v, want %v", i, nodeOK, poolOK, want)
		}
	}
}

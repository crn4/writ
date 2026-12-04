package queue

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

var lim = params.Default().Limits

func retire(t *testing.T, author op.KeyID, counter uint64) *draft.Draft {
	t.Helper()
	o := op.Op{ChainID: []byte("q"), Author: author, Counter: counter, NotAfter: 1, Kind: op.KindRetire}
	o.Body.Retire = op.Retire{Node: op.FactRef{Counter: 1}}
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCountersInOrder(t *testing.T) {
	q := New(t.TempDir())
	a := op.KeyID{1}
	if n, err := q.Next(a, 4); err != nil || n != 5 {
		t.Fatalf("empty queue: %d %v", n, err)
	}
	for _, c := range []struct {
		counter uint64
		want    error
	}{
		{4, ErrCounter}, {6, ErrGap}, {5, nil}, {5, ErrCounter}, {7, ErrGap}, {6, nil},
	} {
		if _, err := q.Put(retire(t, a, c.counter), 4); err != c.want {
			t.Fatalf("counter %d: got %v, want %v", c.counter, err, c.want)
		}
	}
	if cs, _ := q.Counters(a); !slices.Equal(cs, []uint64{5, 6}) {
		t.Fatalf("counters %v", cs)
	}
	if n, _ := q.Next(a, 4); n != 7 {
		t.Fatalf("next %d", n)
	}
	if n, _ := q.Next(a, 9); n != 10 {
		t.Fatalf("next after the chain moved on: %d", n)
	}
}

func TestGetUpdateDrop(t *testing.T) {
	q := New(t.TempDir())
	k, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	p := k.Public()
	pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	a := pk.ID()
	d := retire(t, a, 1)
	if _, err := q.Put(d, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign(&k, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := q.Update(d); err != nil {
		t.Fatal(err)
	}
	got, err := q.Get(a, "1", &lim)
	if err != nil || !got.Signed(0) {
		t.Fatalf("signature lost: %v", err)
	}
	if authors, _ := q.Authors(); len(authors) != 1 || authors[0] != a {
		t.Fatalf("authors %v", authors)
	}
	if _, err := q.Drop(a, "../../x", false); err != ErrName {
		t.Fatalf("traversal: %v", err)
	}
	if _, err := q.Get(a, "../1", &lim); err != ErrName {
		t.Fatalf("traversal on get: %v", err)
	}
	if _, err := q.Drop(a, "1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Get(a, "1", &lim); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("dropped: %v", err)
	}
}

func TestForeignFiles(t *testing.T) {
	dir := t.TempDir()
	q := New(dir)
	a := op.KeyID{2}
	if _, err := q.Put(retire(t, a, 1), 0); err != nil {
		t.Fatal(err)
	}
	ad := q.authorDir(a)
	for _, name := range []string{"01.draft", "x.draft", "0.draft", "2.txt", "4294967296.draft"} {
		if err := os.WriteFile(filepath.Join(ad, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ad, "3.draft"), retire(t, a, 1).Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	cs, _ := q.Counters(a)
	if !slices.Equal(cs, []uint64{1, 3}) {
		t.Fatalf("counters %v", cs)
	}
	if _, err := q.Get(a, "3", &lim); err != ErrCounter {
		t.Fatalf("a draft under another counter's name: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "not-hex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if authors, _ := q.Authors(); len(authors) != 1 {
		t.Fatalf("authors %v", authors)
	}
}

func TestRevokeIsQueuedByHash(t *testing.T) {
	o := op.Op{ChainID: []byte("q"), Author: op.KeyID{1}, NotAfter: 1, Kind: op.KindRevokeEra}
	o.Body.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}}
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	q := New(t.TempDir())
	name, err := q.Put(d, 0)
	if err != nil || name != Name(d) || name[:7] != "revoke-" {
		t.Fatalf("revoke: %q %v", name, err)
	}
	if _, err := q.Put(d, 0); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("the same revoke twice: %v", err)
	}
	if rs, _ := q.Revokes(op.KeyID{1}); len(rs) != 1 || rs[0] != name {
		t.Fatalf("revokes %v", rs)
	}
	if cs, _ := q.Counters(op.KeyID{1}); len(cs) != 0 {
		t.Fatalf("a revoke counted: %v", cs)
	}
	if got, err := q.Get(op.KeyID{1}, name, &lim); err != nil || !got.Op.Kind.IsRevoke() {
		t.Fatalf("get revoke: %v", err)
	}
}

func TestDropKeepsCountersContiguous(t *testing.T) {
	q := New(t.TempDir())
	a := op.KeyID{3}
	for c := uint64(1); c <= 3; c++ {
		if _, err := q.Put(retire(t, a, c), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.Drop(a, "2", false); err != ErrLater {
		t.Fatalf("drop in the middle: %v", err)
	}
	dropped, err := q.Drop(a, "2", true)
	if err != nil || !slices.Equal(dropped, []string{"2", "3"}) {
		t.Fatalf("drop with later: %v %v", dropped, err)
	}
	if cs, _ := q.Counters(a); !slices.Equal(cs, []uint64{1}) {
		t.Fatalf("left %v", cs)
	}
	if n, _ := q.Next(a, 0); n != 2 {
		t.Fatalf("next %d", n)
	}
}

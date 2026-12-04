package follow

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/codec"
)

func TestSaved(t *testing.T) {
	want := Saved{Root: Trust{Height: 7, Hash: [32]byte{7}}, Head: Trust{Height: 77, Hash: [32]byte{1, 2, 3}}}
	b := want.Append(nil)
	if got, err := DecodeSaved(b); err != nil || got != want {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	noHead := Saved{Root: want.Root}
	if got, err := DecodeSaved(noHead.Append(nil)); err != nil || got != noHead {
		t.Fatalf("without a head: %+v %v", got, err)
	}
	for cut := range len(b) {
		if _, err := DecodeSaved(b[:cut]); !errors.Is(err, ErrSaved) {
			t.Fatalf("cut at %d: %v", cut, err)
		}
	}
	for _, tc := range []struct {
		name string
		s    Saved
	}{
		{"root at height 0", Saved{Head: want.Head}},
		{"root past 2^62", Saved{Root: Trust{Height: 1<<62 + 1}}},
		{"head past 2^62", Saved{Root: want.Root, Head: Trust{Height: 1<<62 + 1}}},
	} {
		if _, err := DecodeSaved(tc.s.Append(nil)); !errors.Is(err, ErrSaved) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := DecodeSaved(append(want.Append(nil), 0)); !errors.Is(err, ErrSaved) {
		t.Errorf("trailing bytes: %v", err)
	}
	if _, err := DecodeSaved(append(codec.AppendUint(codec.AppendArray(nil, 5), 2), b[2:]...)); !errors.Is(err, ErrSaved) {
		t.Errorf("another version: %v", err)
	}
	path := filepath.Join(t.TempDir(), "head")
	if err := SaveSaved(path, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSaved(path); err != nil || got != want {
		t.Fatalf("saved and loaded: %+v %v", got, err)
	}
	if _, err := LoadSaved(path + ".none"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
}

func FuzzDecodeSaved(f *testing.F) {
	f.Add((&Saved{Root: Trust{Height: 5, Hash: [32]byte{9}}, Head: Trust{Height: 6}}).Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := DecodeSaved(b)
		if err != nil {
			return
		}
		if got.Root.Height < 1 || got.Root.Height > 1<<62 || got.Head.Height < 0 || got.Head.Height > 1<<62 || !bytes.Equal(got.Append(nil), b) {
			t.Fatalf("%x decodes to %+v", b, got)
		}
	})
}

func TestBound(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	if err := climb(t, c.climber(t, l, &source{c: c}), 20); err != nil {
		t.Fatal(err)
	}
	built := c.trust(13)
	other := built
	other.Hash[0] ^= 1
	for _, tc := range []struct {
		name  string
		root  Trust
		saved *Saved
		want  error
	}{
		{"no saved file", c.trust(7), nil, nil},
		{"the root the ledger was built under", built, &Saved{Root: built}, nil},
		{"a root above the ledger", c.trust(25), &Saved{Root: built}, nil},
		{"another root at a lower height", c.trust(7), &Saved{Root: built}, ErrRebind},
		{"another hash at the same height", other, &Saved{Root: built}, ErrRebind},
		{"a root at the ledger's height", c.trust(20), &Saved{Root: built}, ErrRebind},
		{"a damaged saved file", built, &Saved{}, ErrRebind},
	} {
		if err := Bound(l, tc.root, tc.saved); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestPinnedSaved(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	root := c.trust(13)
	p := c.pinned(t, l, root, c.now, &source{c: c})
	prev := Saved{Root: c.trust(1), Head: c.trust(5)}
	if got := p.Saved(prev); got != prev {
		t.Fatalf("a pending pin changed the saved head: %+v", got)
	}
	if _, err := c.fresh(t, p, 25); err != nil {
		t.Fatal(err)
	}
	if got := p.Saved(prev); got != (Saved{Root: root, Head: c.trust(25)}) {
		t.Fatalf("after a head at the ledger's height: %+v", got)
	}
	if _, err := c.fresh(t, p, 24); err != nil {
		t.Fatal(err)
	}
	if got := p.Saved(Saved{Root: root, Head: c.trust(25)}); got != (Saved{Root: root, Head: c.trust(25)}) {
		t.Fatalf("a head below the ledger replaced the saved one: %+v", got)
	}
	l = c.ledger()
	p = c.pinned(t, l, root, c.now, &source{c: c})
	if _, err := c.fresh(t, p, 13); err != nil {
		t.Fatal(err)
	}
	if got := p.Saved(Saved{Root: c.trust(1), Head: c.trust(9)}); got != (Saved{Root: root, Head: root}) {
		t.Fatalf("a new root kept the old head: %+v", got)
	}
}

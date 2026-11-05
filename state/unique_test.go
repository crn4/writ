package state_test

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	now = uint64(1_800_000_000)
	day = params.Day
)

func pub(name string) op.PubKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, name)
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)}
}

func path(t testing.TB, labels ...string) op.Path {
	t.Helper()
	p, err := op.NewPath(labels...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type world struct {
	t       testing.TB
	s       *state.State
	era     state.EID
	alice   state.KID
	counter uint64
}

func newWorld(t testing.TB) *world {
	t.Helper()
	g := &state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(), RootKeys: []op.PubKey{pub("root")}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: pub("anchor")}}}
	s, err := state.New(g)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, s: s}
	w.alice = s.AddSubject(pub("alice"), []byte("alice"))
	area, err := op.NewArea(op.AreaItem{Path: path(t, "t1"), Subtree: true})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})
	if err != nil {
		t.Fatal(err)
	}
	s.Touch(state.NoKey, 1, now, false)
	w.era = s.AddEra(state.Era{RefAuthor: state.NoKey, RefCounter: 1, Subject: w.alice, Issuer: state.NoEra, NodeLimit: 100000, DeviceLimit: 100000, FactLimit: 100000, Term: now + 365*day}, caps.Bytes())
	return w
}

type nodeSpec struct {
	name  string
	area  string
	owner *state.KID
	ipv4  [4]byte
}

func (w *world) node(spec nodeSpec) state.FID {
	w.counter++
	k := pub(fmt.Sprint("node", w.counter))
	wg := [op.WireGuardKeySize]byte{byte(w.counter), byte(w.counter >> 8), 7}
	ns := state.NodeSpec{Key: k, KeyID: k.ID(), WireGuard: wg, WireGuardID: op.WireGuardID(&wg), Name: []byte(spec.name),
		HasIPv4: spec.ipv4 != [4]byte{}, IPv4: spec.ipv4}
	if spec.owner != nil {
		ns.Personal, ns.Subject = true, *spec.owner
	} else {
		ns.Area = path(w.t, spec.area)
	}
	f := state.Fact{RefAuthor: w.alice, RefCounter: w.counter, Basis: w.era, Author: w.alice}
	id := w.s.AddNode(f, &ns)
	w.s.RegisterFacts(w.alice, w.counter, id, 1)
	w.s.Touch(w.alice, w.counter, now, false)
	return id
}

func loaded(t testing.TB, s *state.State) *state.State {
	t.Helper()
	s.Commit()
	var tk snapshot.Taker
	f := tk.File(s, 1, now, 2, 1<<20)
	r, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCheckUnique(t *testing.T) {
	q := params.Default().Quarantine
	ip := [4]byte{100, 64, 0, 9}
	cases := []struct {
		name  string
		build func(w *world) uint64
		want  error
	}{
		{"distinct names", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", area: "t1"})
			w.node(nodeSpec{name: "b", area: "t1"})
			return now
		}, nil},
		{"one name in two areas", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", area: "t1"})
			w.node(nodeSpec{name: "a", area: "t2"})
			return now
		}, nil},
		{"one name twice in an area", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", area: "t1"})
			w.node(nodeSpec{name: "a", area: "t1"})
			return now
		}, state.ErrUnique},
		{"a name passed on by a retired node", func(w *world) uint64 {
			old := w.node(nodeSpec{name: "a", area: "t1"})
			w.s.Retire(old, now)
			w.node(nodeSpec{name: "a", area: "t1"})
			return now
		}, nil},
		{"a name reused after the quarantine", func(w *world) uint64 {
			old := w.node(nodeSpec{name: "a", area: "t1"})
			w.s.Retire(old, now)
			w.node(nodeSpec{name: "a", area: "t1"})
			return now + q
		}, nil},
		{"an older holder still in force", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", area: "t1"})
			newer := w.node(nodeSpec{name: "a", area: "t1"})
			w.s.Retire(newer, now)
			return now + q
		}, state.ErrUnique},
		{"one name on two devices of a subject", func(w *world) uint64 {
			w.node(nodeSpec{name: "phone", owner: &w.alice})
			w.node(nodeSpec{name: "phone", owner: &w.alice})
			return now
		}, state.ErrUnique},
		{"one device name of two subjects", func(w *world) uint64 {
			bob := w.s.AddSubject(pub("bob"), []byte("bob"))
			w.node(nodeSpec{name: "phone", owner: &w.alice})
			w.node(nodeSpec{name: "phone", owner: &bob})
			return now
		}, nil},
		{"a device and an area node of one name", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", owner: &w.alice})
			w.node(nodeSpec{name: "a", area: "t1"})
			return now
		}, nil},
		{"one address twice", func(w *world) uint64 {
			w.node(nodeSpec{name: "a", area: "t1", ipv4: ip})
			w.node(nodeSpec{name: "b", area: "t2", ipv4: ip})
			return now
		}, state.ErrUnique},
		{"an address passed on", func(w *world) uint64 {
			old := w.node(nodeSpec{name: "a", area: "t1", ipv4: ip})
			w.s.Retire(old, now)
			w.node(nodeSpec{name: "b", area: "t2", ipv4: ip})
			return now
		}, nil},
		{"two labels", func(w *world) uint64 {
			w.s.AddSubject(pub("bob"), []byte("bob"))
			w.s.AddSubject(pub("carol"), []byte("carol"))
			return now
		}, nil},
		{"one label twice", func(w *world) uint64 {
			w.s.AddSubject(pub("bob"), []byte("bob"))
			w.s.AddSubject(pub("bob2"), []byte("bob"))
			return now
		}, state.ErrUnique},
		{"one label in quarantine", func(w *world) uint64 {
			old := w.s.AddSubject(pub("bob"), []byte("bob"))
			w.s.RevokeSubject(old, now)
			w.s.AddSubject(pub("bob2"), []byte("bob"))
			return now + q - 1
		}, state.ErrUnique},
		{"one label after the quarantine", func(w *world) uint64 {
			old := w.s.AddSubject(pub("bob"), []byte("bob"))
			w.s.RevokeSubject(old, now)
			w.s.AddSubject(pub("bob2"), []byte("bob"))
			return now + q
		}, nil},
		{"an older label holder still taken", func(w *world) uint64 {
			w.s.AddSubject(pub("bob"), []byte("bob"))
			newer := w.s.AddSubject(pub("bob2"), []byte("bob"))
			w.s.RevokeSubject(newer, now)
			return now + q
		}, state.ErrUnique},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			at := tc.build(w)
			if err := w.s.CheckUnique(at); !errors.Is(err, tc.want) {
				t.Fatalf("live: got %v, want %v", err, tc.want)
			}
			if err := loaded(t, w.s).CheckUnique(at); !errors.Is(err, tc.want) {
				t.Fatalf("loaded: got %v, want %v", err, tc.want)
			}
			if err := w.s.Rebuilt().CheckUnique(at); !errors.Is(err, tc.want) {
				t.Fatalf("rebuilt: got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLoadRefusesDuplicateKeys(t *testing.T) {
	twoNodes := func(w *world, same bool) {
		for i := range 2 {
			k := pub(fmt.Sprint("wgnode", i))
			wg := [op.WireGuardKeySize]byte{42}
			if !same {
				wg[1] = byte(i)
			}
			id := w.s.AddNode(state.Fact{RefAuthor: w.alice, RefCounter: uint64(200 + i), Basis: w.era, Author: w.alice},
				&state.NodeSpec{Key: k, KeyID: k.ID(), WireGuard: wg, WireGuardID: op.WireGuardID(&wg), Name: []byte(fmt.Sprint("w", i)), Area: path(t, "t1")})
			w.s.RegisterFacts(w.alice, uint64(200+i), id, 1)
			w.s.Touch(w.alice, uint64(200+i), now, false)
		}
	}
	for _, tc := range []struct {
		name  string
		build func(w *world)
		ok    bool
	}{
		{"distinct keys", func(w *world) { twoNodes(w, false) }, true},
		{"a subject key twice", func(w *world) { w.s.AddSubject(pub("alice"), []byte("alice2")) }, false},
		{"a node key equal to a subject key", func(w *world) {
			k := pub("alice")
			wg := [op.WireGuardKeySize]byte{9}
			id := w.s.AddNode(state.Fact{RefAuthor: w.alice, RefCounter: 99, Basis: w.era, Author: w.alice},
				&state.NodeSpec{Key: k, KeyID: k.ID(), WireGuard: wg, WireGuardID: op.WireGuardID(&wg), Name: []byte("x"), Area: path(t, "t1")})
			w.s.RegisterFacts(w.alice, 99, id, 1)
			w.s.Touch(w.alice, 99, now, false)
		}, false},
		{"two nodes with one WireGuard key", func(w *world) { twoNodes(w, true) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.build(w)
			w.s.Commit()
			var tk snapshot.Taker
			f := tk.File(w.s, 1, now, 2, 1<<20)
			if _, err := f.State(); (err == nil) != tc.ok {
				t.Fatalf("loaded: %v, want %v", err, tc.ok)
			}
		})
	}
}

func BenchmarkCheckUnique(b *testing.B) {
	w := newWorld(b)
	for i := range 20000 {
		f := w.node(nodeSpec{name: fmt.Sprint("n", i%5000), area: fmt.Sprint("a", i/5000), ipv4: [4]byte{100, 64 + byte(i>>16), byte(i >> 8), byte(i)}})
		if i%7 == 0 {
			w.s.Retire(f, now)
		}
	}
	for i := range 5000 {
		w.s.AddSubject(pub(fmt.Sprint("s", i)), []byte(fmt.Sprint("s", i)))
	}
	s := loaded(b, w.s)
	if err := s.CheckUnique(now); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := s.CheckUnique(now); err != nil {
			b.Fatal(err)
		}
	}
}

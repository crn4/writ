package state_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

type loadWorld struct {
	s          *state.State
	alice, bob state.KID
	poolKey    state.KID
	pool       state.FID
}

func newLoadWorld(t *testing.T) *loadWorld {
	t.Helper()
	w := newWorld(t)
	s := w.s
	s.Touch(w.alice, 1, now, true)
	f := state.Fact{RefAuthor: w.alice, RefCounter: 1, Basis: w.era, Author: w.alice}
	pool := s.AddPool(f, &op.Pool{Key: pub("pool"), Owner: path(t, "t1"), MemberLimit: 1})
	s.RegisterFacts(w.alice, 1, pool, 1)
	bob := s.AddSubject(pub("bob"), []byte("bob"))
	s.RevokeSubject(bob, now)
	return &loadWorld{s: s, alice: w.alice, bob: bob, poolKey: s.Pool(pool).Key, pool: pool}
}

func load(s *state.State, edit func(sec state.Section, id uint32, rec []byte) []byte) error {
	l := state.NewLoader()
	counts := [state.Sections]int{1, s.KeyCount(), s.EraCount(), s.FactCount()}
	for sec := range state.Sections {
		for id := range counts[sec] {
			rec := edit(sec, uint32(id), s.AppendRecord(nil, sec, uint32(id)))
			d := codec.NewDecoder(rec)
			if err := l.Add(sec, &d); err != nil {
				return err
			}
			if err := d.Done(); err != nil {
				return err
			}
		}
	}
	_, err := l.Finish()
	return err
}

func at(t *testing.T, rec, mark []byte) int {
	t.Helper()
	i := bytes.Index(rec, mark)
	if i < 0 || bytes.Count(rec, mark) != 1 {
		t.Fatalf("unexpected record layout %x", rec)
	}
	return i
}

func TestLoaderRefuses(t *testing.T) {
	w := newLoadWorld(t)
	s := w.s
	keyRec := func(k state.KID) []byte { return s.AppendRecord(nil, state.SectionKeys, uint32(k)) }
	role := at(t, keyRec(w.poolKey), pub("pool").Bytes) + len(pub("pool").Bytes)
	if keyRec(w.poolKey)[role] != byte(state.RolePool) || s.AppendRecord(nil, state.SectionFacts, uint32(w.pool))[1] != byte(state.FactPool) {
		t.Fatal("unexpected record layout")
	}
	aliveDead := at(t, keyRec(w.alice), []byte("\xf4\x65alice"))
	revokedDead := at(t, keyRec(w.bob), []byte("\xf5\x63bob"))
	for _, tc := range []struct {
		name string
		sec  state.Section
		id   uint32
		at   int
		to   byte
		ok   bool
	}{
		{"as recorded", state.SectionKeys, uint32(w.poolKey), role, byte(state.RolePool), true},
		{"key role 3", state.SectionKeys, uint32(w.poolKey), role, 3, false},
		{"fact kind 4", state.SectionFacts, uint32(w.pool), 1, 4, false},
		{"a subject key dead without a revocation", state.SectionKeys, uint32(w.alice), aliveDead, 0xf5, false},
		{"a revoked subject key not dead", state.SectionKeys, uint32(w.bob), revokedDead, 0xf4, false},
	} {
		err := load(s, func(sec state.Section, id uint32, rec []byte) []byte {
			if sec == tc.sec && id == tc.id {
				rec[tc.at] = tc.to
			}
			return rec
		})
		if (err == nil) != tc.ok || !tc.ok && !errors.Is(err, state.ErrRecord) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestLoaderRefusesARootSetGenesisWouldRefuse(t *testing.T) {
	g := &state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(), RootKeys: []op.PubKey{pub("root1"), pub("root2"), pub("root3")},
		Threshold: 2, Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: pub("anchor")}}}
	s, err := state.New(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []state.Genesis{
		{RootKeys: []op.PubKey{pub("root1"), pub("root2"), pub("root3")}, Threshold: 1},
		{RootKeys: []op.PubKey{pub("root1"), pub("root1")}, Threshold: 2},
	} {
		bad.ChainID, bad.Params, bad.Anchors = g.ChainID, g.Params, g.Anchors
		if _, err := state.New(&bad); !errors.Is(err, state.ErrGenesis) {
			t.Errorf("genesis with %d root keys and threshold %d: %v", len(bad.RootKeys), bad.Threshold, err)
		}
	}
	recorded := []byte{0x83, 0, 1, 2, 2}
	where := at(t, s.AppendRecord(nil, state.SectionControl, 0), recorded)
	for _, tc := range []struct {
		name string
		to   []byte
		ok   bool
	}{
		{"as recorded", recorded, true},
		{"every root key", []byte{0x83, 0, 1, 2, 3}, true},
		{"one root key twice", []byte{0x83, 0, 0, 2, 2}, false},
		{"one root key three times", []byte{0x83, 1, 1, 1, 2}, false},
		{"a threshold of half or less", []byte{0x83, 0, 1, 2, 1}, false},
	} {
		err := load(s, func(sec state.Section, id uint32, rec []byte) []byte {
			if sec == state.SectionControl {
				copy(rec[where:], tc.to)
			}
			return rec
		})
		if (err == nil) != tc.ok || !tc.ok && !errors.Is(err, state.ErrRecord) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	next, err := op.NewPubKeys(pub("root4"), pub("root5"), pub("root6"))
	if err != nil {
		t.Fatal(err)
	}
	s.SetRootKeys(&next, 2)
	roots, _ := s.Root()
	recorded = []byte{0x83, byte(roots[0]), byte(roots[1]), byte(roots[2]), 2}
	where = at(t, s.AppendRecord(nil, state.SectionControl, 0), recorded)
	for _, tc := range []struct {
		name string
		to   []byte
		ok   bool
	}{
		{"the new root keys", recorded, true},
		{"a root key the RootKeys replaced", []byte{0x83, 0, byte(roots[1]), byte(roots[2]), 2}, false},
	} {
		err := load(s, func(sec state.Section, id uint32, rec []byte) []byte {
			if sec == state.SectionControl {
				copy(rec[where:], tc.to)
			}
			return rec
		})
		if (err == nil) != tc.ok || !tc.ok && !errors.Is(err, state.ErrRecord) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
